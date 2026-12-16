"""FirewallPolicy's `proxy to`: the check, the upstreams, the embedding,
what a node writes for it and when it cannot, and the node's text
terminating the selected pods' connections through fwl's oracles.

docs/kubernetes.md, "Handing connections to a proxy"; firewall.py,
"Handing connections to a proxy".
"""

import json
import textwrap

import pytest

from f_agent import firewall
from f_agent import fqdn
from f_agent import identity as ids
from f_agent import model
from f_agent import translate

from fwl import analyzer, bpf_runner, parser, pkt
from fwl import runner as fwl_runner

import test_firewall as tf

EGRESS = textwrap.dedent("""\
  endpoints pods

  # What the selected pods send: names dropped, the rest of 80 and 443
  # handed to the proxy.
  @tc_ingress(pods)
  allow if conntrack(pkt).state in [established, related] and not l7
  drop if pkt.dst_port == 443 and tls.sni == "evil.example"
  proxy to squid if pkt.proto == tcp and pkt.dst_port in [80, 443]
  """)

SERVICE = {"service": {"namespace": "egress", "name": "squid"}, "port": 3128}

def _syn(src, sport, dst="203.0.113.9", dport=443):
  return (f'tcp(src_ip="{src}", dst_ip="{dst}", src_port={sport}, '
          f'dst_port={dport}, syn=true, seq=1000)')

def _hello(src, sport, sni, dst="203.0.113.9"):
  return (f'tls(src_ip="{src}", dst_ip="{dst}", src_port={sport}, '
          f'sni="{sni}")')

EGRESS_TESTS = [
  {"name": "443 is terminated for the proxy", "hook": "tc_ingress",
   "sequence": [
     {"name": "the SYN", "builder": _syn("10.244.1.11", 41000),
      "expected": {"bpf_action": "allow", "l7": {"state": "terminate"}}},
     {"name": "its hello goes up",
      "builder": _hello("10.244.1.11", 41000, "www.example.com"),
      "expected": {"bpf_action": "allow", "l7": {"state": "terminate"}}}]},
]

# A `proxy to` by name: only names under .corp.example to the proxy,
# the rest of 443 onward from the node; 10.0.0.0/8 exempted.
BY_NAME = textwrap.dedent("""\
  endpoints pods

  @tc_ingress(pods)
  allow if conntrack(pkt).state in [established, related] and not l7
  allow if pkt.dst_ip in [10.0.0.0/8]
  drop if pkt.dst_port == 443 and tls.sni == "evil.example"
  """) + (
    "proxy to squid if pkt.proto == tcp and pkt.dst_port == 443 and "
    "tls.sni ends_with \".corp.example\"\n")

BY_NAME_TESTS = [
  {"name": "443 is terminated, f-l7 decides the name", "hook": "tc_ingress",
   "sequence": [
     {"name": "the SYN", "builder": _syn("10.244.1.11", 41000),
      "expected": {"bpf_action": "allow", "l7": {"state": "terminate"}}},
     {"name": "an exempted destination is not",
      "builder": _syn("10.244.1.11", 41001, dst="10.1.2.3"),
      "expected": {"bpf_action": "allow", "l7": {"state": "none"}}}]},
]

def egress(name="egress-proxy", **over):
  spec = {"podSelector": {"matchLabels": {"app": "web"}},
          "upstreams": {"squid": dict(SERVICE)},
          "policy": EGRESS, "tests": EGRESS_TESTS}
  spec.update(over)
  return firewall.FirewallPolicy(name, spec)

def squid(ips=("10.96.0.50",), ports=(3128,)):
  return model.Service(
    "egress", "squid", cluster_ips=tuple(ips),
    ports=tuple(model.ServicePort("p", p, "TCP", p) for p in ports))

def cluster(*policies, service=True):
  c = tf.cluster(*policies)
  c.namespaces["egress"] = model.Namespace(
    "egress", {"kubernetes.io/metadata.name": "egress"})
  if service:
    c.services["egress/squid"] = squid()
  return c

def refused(policy):
  c = firewall.check(policy)
  assert not c.ok
  return c.error

def _proxies(text):
  """The node text's `proxy to` rules."""
  return [x for x in text.splitlines() if x.startswith("proxy to ")]

def _block(text, hook="tc_ingress", zone="pods"):
  start = text.index(f"@{hook}({zone})")
  end = text.find("\n\n", start)
  return text[start:] if end < 0 else text[start:end]

class TestCheck:
  """What a policy with `proxy to` must be."""

  def test_the_documented_shape_passes_its_own_tests(self):
    c = firewall.check(egress())
    assert c.ok, firewall.format_check(c)
    assert [r.passed for r in c.results] == [True]
    e = c.embedded
    assert e.upstreams == (firewall.UpstreamSpec(
      "squid", 3128, service=("egress", "squid")),)
    assert [r.proxy for r in e.by_name()] == ["", "squid"]

  def test_the_embedding(self):
    e = tf.checked(egress())
    pre = e.prefix
    rule = e.l7_lines("pods", "tc_ingress")
    assert rule[2].startswith("# FirewallPolicy egress-proxy rule 2")
    assert rule[3] == (
      f"proxy to {pre}_squid if pkt.src_ip in {pre}_l7src and "
      "(pkt.proto == tcp and pkt.dst_port in [ 80 , 443 ])")
    # Where it cannot hand over, f-l7 resets the same connections, for
    # any opening bytes.
    reset = e.l7_lines("pods", "tc_ingress", proxy=False)
    assert reset[3] == (
      f"drop if pkt.src_ip in {pre}_l7src and (pkt.proto == tcp and "
      "pkt.dst_port in [ 80 , 443 ]) and (tls.present or not "
      "tls.present)")
    # Without Layer 7, the head drops them per packet.
    head = e.lines("pods", "tc_ingress", l7=False)
    assert head[1].startswith(f"drop if pkt.endpoint in {pre} and not (")
    assert head[1].endswith("and (pkt.proto == tcp and pkt.dst_port in "
                            "[ 80 , 443 ])")
    assert e.lines("pods", "tc_ingress") == []
    assert e.upstream_lines({"squid": "10.96.0.50"}) == [
      f"upstream {pre}_squid {{ address = 10.96.0.50 port = 3128 }}\n"]

  def test_the_datapath_reads_the_sources_while_it_hands_over(self):
    e = tf.checked(egress())
    proxy = "".join(e.declarations("/t", 64, dual=True, l7=True,
                                   proxy=True))
    assert f"table {e.prefix}_l7src6 {{" in proxy
    assert "l7_only" not in proxy
    reset = "".join(e.declarations("/t", 64, dual=True, l7=True))
    assert reset.count("l7_only = true") == 2

  def test_an_address_upstream(self):
    e = tf.checked(egress(upstreams={"squid": {"address": "2001:db8::5",
                                               "port": 3128}}))
    assert e.upstreams[0].address == "2001:db8::5"

  def test_mode_proxy_v2_is_said_or_left_out(self):
    e = tf.checked(egress(upstreams={"squid": {"address": "10.0.0.1",
                                               "port": 3128,
                                               "mode": "proxy_v2"}}))
    assert e.upstreams[0].port == 3128

  @pytest.mark.parametrize("upstreams, why", [
    ({}, "spec.upstreams names no squid"),
    ({"squid": {"port": 3128}}, "give an address or a service"),
    ({"squid": {"address": "10.0.0.1", "service": SERVICE["service"],
                "port": 1}}, "give an address or a service"),
    ({"squid": {"address": "proxy", "port": 3128}}, "is not an IPv4"),
    ({"squid": {"address": "10.0.0.1", "port": 0}}, "port is a number"),
    ({"squid": {"address": "10.0.0.1", "port": 3128, "weight": 1}},
     "unknown field weight"),
    # A cluster routes the proxy's replies to a pod's address to the pod.
    ({"squid": {"address": "10.0.0.1", "port": 3128,
                "mode": "transparent"}},
     "mode transparent is not built in a cluster"),
    ({"squid": {"address": "10.0.0.1", "port": 3128, "mode": "splice"}},
     "mode is proxy_v2"),
    ({"squid": {"service": {"name": "squid"}, "port": 3128}},
     "service is {namespace, name}"),
    ({"squid": dict(SERVICE), "other": dict(SERVICE)},
     "spec.upstreams.other is named by no `proxy to`"),
    ({"Squid": dict(SERVICE)}, "not an FWL name"),
  ])
  def test_upstreams_refused(self, upstreams, why):
    err = refused(egress(upstreams=upstreams, tests=[]))
    assert why in err, err

  @pytest.mark.parametrize("policy, why", [
    ("""\
     upstream squid { address = 10.0.0.1 port = 3128 }
     endpoints pods
     @tc_ingress(pods)
     proxy to squid if pkt.dst_port == 443
     """, "is declared in spec.upstreams"),
    ("""\
     endpoints pods
     @tc_ingress(pods)
     proxy to squid if pkt.src_ip in [10.244.0.0/16] and pkt.dst_port == 443
     """, "the agent selects the pods"),
    ("""\
     endpoints pods
     @tc_egress(pods)
     proxy to squid if pkt.dst_port == 443
     """, "Rules by name go in @tc_ingress(pods)"),
    ("""\
     endpoints pods
     @tc_ingress(pods)
     proxy to squid if pkt.proto == udp and pkt.dst_port == 443
     """, "hands on a TCP connection"),
  ])
  def test_what_is_refused(self, policy, why):
    err = refused(egress(policy=textwrap.dedent(policy), tests=[]))
    assert why in err, err

  def test_an_allow_that_says_not_l7_stands(self):
    e = tf.checked(egress(policy=textwrap.dedent("""\
      endpoints pods
      @tc_ingress(pods)
      allow if pkt.dst_ip in [10.0.0.0/8] and not l7
      proxy to squid if pkt.dst_port == 443
      """), tests=[]))
    assert e.proxies()[0].emitted.startswith("proxy to ")

  def test_a_name_and_a_destination_are_read(self):
    e = tf.checked(egress(policy=BY_NAME, tests=BY_NAME_TESTS))
    pre = e.prefix
    rule = e.l7_lines("pods", "tc_ingress")
    # The allow above is carried into the rules by name, as for drops
    # by name: f-l7 reads it, and the datapath does not terminate what
    # it exempts.
    assert rule[-1] == (
      f"proxy to {pre}_squid if pkt.src_ip in {pre}_l7src and not "
      "(pkt.dst_ip in [ 10.0.0.0/8 ]) and (pkt.proto == tcp and "
      "pkt.dst_port == 443 and tls.sni ends_with \".corp.example\")")
    # Without Layer 7 the head drops what it could hand over, its name
    # unread.
    head = e.lines("pods", "tc_ingress", l7=False)
    assert head[-1].endswith("and (pkt.proto == tcp and pkt.dst_port == "
                             "443)")
    assert "tls.sni" not in head[-1]

  def test_the_packet_part_of_a_condition(self):
    toks = list(parser._PARSER.lex(
      'pkt.dst_port == 443 and (tls.sni == "a" or tls.sni == "b") and '
      'not pkt.dst_ip in [ 1.2.3.0/24 , 5.6.7.8 ]'))
    assert " ".join(str(t) for t in firewall.packet_tokens(toks)) == (
      "pkt.dst_port == 443 and not pkt.dst_ip in [ 1.2.3.0/24 , 5.6.7.8 ]")

class TestTranslate:
  """What a node writes for it."""

  def test_the_service_is_resolved_and_the_connections_handed_over(self):
    p = tf.plan(cluster(egress()), l7=True)
    e = tf.checked(egress())
    assert p.firewall_partial == {}
    assert (f"upstream {e.prefix}_squid {{ address = 10.96.0.50 port = "
            "3128 }") in p.text
    lines = _block(p.text).splitlines()
    proxy = next(i for i, x in enumerate(lines) if x.startswith("proxy to"))
    drop = next(i for i, x in enumerate(lines)
                if "evil.example" in x and x.startswith("drop"))
    assert drop < proxy < len(lines) - 1
    assert p.tables[f"{e.prefix}_l7src"] == {"10.244.1.11/32"}
    prog = analyzer.analyze(parser.parse(p.text))
    park = next(z for z in prog.programs
                if z.zone_name == "pods" and z.hook.kind == "tc_ingress")
    assert park.l7_park.terminate is not None
    assert f"{e.prefix}_l7src" in str(park.l7_park.terminate)

  def test_an_ipv6_only_service(self):
    c = cluster(egress())
    c.services["egress/squid"] = model.Service(
      "egress", "squid", cluster_ips6=("fd00:96::50",),
      ports=(model.ServicePort("p", 3128, "TCP", 3128),))
    p = tf.plan(c, l7=True)
    assert "address = fd00:96::50 port = 3128" in p.text

  @pytest.mark.parametrize("service, why", [
    (None, "Service egress/squid does not exist"),
    (model.Service("egress", "squid"), "has no ClusterIP"),
    (model.Service("egress", "squid", cluster_ips=("10.96.0.50",),
                   ports=(model.ServicePort("p", 8080, "TCP", 8080),)),
     "has no TCP port 3128"),
  ])
  def test_an_upstream_that_does_not_resolve_is_reset(self, service, why):
    c = cluster(egress(), service=False)
    if service is not None:
      c.services["egress/squid"] = service
    p = tf.plan(c, l7=True)
    assert why in p.firewall_partial["egress-proxy"]
    assert "f-l7 resets what it would hand over" in (
      p.firewall_partial["egress-proxy"])
    assert not _proxies(p.text)
    assert "upstream " not in p.text
    assert "(tls.present or not tls.present)" in p.text
    analyzer.analyze(parser.parse(p.text))

  def test_without_layer_7_the_head_drops_them(self):
    p = tf.plan(cluster(egress()))
    e = tf.checked(egress())
    assert not _proxies(p.text) and "upstream " not in p.text
    why = p.firewall_partial["egress-proxy"]
    assert "no Layer 7" in why and "is dropped" in why
    head = _block(p.text).splitlines()
    assert any(x.startswith(f"drop if pkt.endpoint in {e.prefix} and")
               and x.endswith("pkt.dst_port in [ 80 , 443 ])")
               for x in head)
    analyzer.analyze(parser.parse(p.text))

  def test_past_the_maps_the_kernel_allows_f_l7_resets(self, monkeypatch):
    # On a shape with no room for the sources' maps, the node writes the
    # reset, which costs none, and says why.
    monkeypatch.setattr(translate, "pods_ingress_maps", lambda text, z: 65)
    p = tf.plan(cluster(egress()), l7=True)
    why = p.firewall_partial["egress-proxy"]
    assert "65 maps, and the kernel allows 64" in why
    assert not _proxies(p.text)

  def test_the_count_of_maps_is_the_pods_ingress_objects(self):
    p = tf.plan(cluster(egress()), l7=True)
    n = translate.pods_ingress_maps(p.text)
    assert 10 < n <= translate.MAPS_MAX

# --- The node's text, through fwl's oracles ---------------------------------

def _case(p, endpoint, src, steps):
  """A .pkt case of the node's text at the pods' @tc_ingress for the
  endpoint at `src` (an address, or a list of them)."""
  srcs = [src] if isinstance(src, str) else list(src)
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
  return f"""name: "the node's text with a FirewallPolicy's proxy to"
source_fw: |
{textwrap.indent(p.text, "  ")}
hook: tc_ingress
ingress_zone: pods
endpoint_ident: {endpoint}
endpoint_addrs: {json.dumps(srcs)}
table_data:
{tdata}
sequence:
{chr(10).join(seq)}
"""

def _run(path):
  result = fwl_runner.run_case(pkt.load(path))
  statuses = {o.name: (o.status, o.detail) for o in result.oracles}
  assert statuses["interpreter"][0] == "pass", statuses
  if bpf_runner._can_load_bpf():
    assert statuses["bpf"][0] == "pass", statuses

@pytest.mark.parametrize("dual", [False, True])
@pytest.mark.parametrize("routing", ["native", "tunnel"])
def test_the_nodes_text_terminates_the_selected_pods(tmp_path, dual,
                                                     routing):
  c = cluster(egress())
  if dual:
    c.nodes["n1"].pod_cidr6 = "fd00:10:244:1::/64"
    c.nodes["n2"].pod_cidr6 = "fd00:10:244:2::/64"
  p = tf.plan(c, l7=True, routing=routing, drop_events=100)
  assert p.firewall_partial == {}
  web, sshd = p.pod_idents["shop/web"], p.pod_idents["shop/sshd"]
  steps = [
    ("web's SYN to 443 is terminated", _syn("10.244.1.11", 41000),
     "allow", "{ state: terminate }"),
    ("its hello goes up to f-l7's socket",
     _hello("10.244.1.11", 41000, "www.example.com"), "allow",
     "{ state: terminate }"),
    ("web's SYN to 80 is terminated", _syn("10.244.1.11", 41001, dport=80),
     "allow", "{ state: terminate }"),
    ("web's SYN to 8443 is not held",
     _syn("10.244.1.11", 41002, dport=8443), "allow", None),
  ]
  path = tmp_path / "web.pkt"
  path.write_text(_case(p, web, "10.244.1.11", steps))
  _run(path)
  # sshd is not selected: while the policy hands connections over, its
  # sources are the datapath's too, and so are those of its drop by
  # name, which hold only the selected pods.
  steps = [
    ("sshd's SYN to 443 is not held", _syn("10.244.1.10", 41010),
     "allow", None),
    ("sshd's SYN to 80 is not held", _syn("10.244.1.10", 41011, dport=80),
     "allow", None),
  ]
  path = tmp_path / "sshd.pkt"
  path.write_text(_case(p, sshd, "10.244.1.10", steps))
  _run(path)

def _beside_tls(dual=False, routing="native"):
  """The node's plan with BY_NAME on web, an FQDNPolicy's tls on web
  (*.example.com, where the SNI suffices), and a NetworkPolicy
  admitting web to 198.51.100.0/24 on 443."""
  netpol = model.Policy("shop", "web-out", {
    "podSelector": {"matchLabels": {"app": "web"}},
    "policyTypes": ["Egress"],
    "egress": [{"to": [{"ipBlock": {"cidr": "198.51.100.0/24"}}],
                "ports": [{"protocol": "TCP", "port": 443}]}]})
  c = cluster(egress(policy=BY_NAME, tests=BY_NAME_TESTS))
  c.policies[netpol.key] = netpol
  if dual:
    c.nodes["n1"].pod_cidr6 = "fd00:10:244:1::/64"
    c.nodes["n2"].pod_cidr6 = "fd00:10:244:2::/64"
  c.fqdn_policies["shop/out"] = fqdn.FQDNPolicy("shop", "out", {
    "podSelector": {"matchLabels": {"app": "web"}},
    "tls": {"sniSuffices": True},
    "egress": [{"names": ["*.example.com"],
                "ports": [{"protocol": "TCP", "port": 443}]}]})
  return tf.plan(c, l7=True, routing=routing, drop_events=100)

def _tail_rules(p):
  """(the first rule of the pods' datapath tail, the block's last rule),
  as indices in the pods' @tc_ingress block."""
  prog = analyzer.analyze(parser.parse(p.text))
  zp = next(z for z in prog.programs
            if z.zone_name == "pods" and z.hook.kind == "tc_ingress")
  assert zp.l7_park.tail is not None
  return zp.l7_park.tail, len(zp.rules) - 1

@pytest.mark.parametrize("dual", [False, True])
@pytest.mark.parametrize("routing", ["native", "tunnel"])
def test_by_name_beside_tls_a_terminated_connection_keeps_its_admission(
    tmp_path, dual, routing):
  # A `proxy to` by name beside an FQDNPolicy's tls: web's 443 is
  # terminated, and what the proxy does not take is decided as without
  # it, by the FQDNPolicy's names and then by what the sender's policy
  # admits, which the terminate step keeps in the entry for f-l7 (the
  # datapath tail's pick).
  p = _beside_tls(dual, routing)
  assert p.firewall_partial == {}
  web, sshd = p.pod_idents["shop/web"], p.pod_idents["shop/sshd"]
  admitted, last = _tail_rules(p)
  fqdn_dst, np_dst = "203.0.113.9", "198.51.100.7"
  steps = [
    ("a SYN where only the FQDNPolicy's names admit web: terminated, the "
     "tail's drop kept", _syn("10.244.1.11", 41000, fqdn_dst), "allow",
     f"{{ state: terminate, tail: {last} }}"),
    ("a SYN where the NetworkPolicy admits web: terminated, the tail's "
     "admission kept", _syn("10.244.1.11", 41001, np_dst), "allow",
     f"{{ state: terminate, tail: {admitted} }}"),
    ("an exempted destination: parked for the FQDNPolicy's names, as "
     "without the policy, from web's own address",
     _syn("10.244.1.11", 41002, "10.1.2.3"), "allow", "{ state: pending }"),
  ]
  path = tmp_path / "web.pkt"
  path.write_text(_case(p, web, "10.244.1.11", steps))
  _run(path)
  # sshd is no policy's: held by the FQDNPolicy's port, not terminated.
  steps = [
    ("sshd's SYN is parked, not terminated",
     _syn("10.244.1.10", 41010, fqdn_dst), "allow", "{ state: pending }"),
  ]
  path = tmp_path / "sshd.pkt"
  path.write_text(_case(p, sshd, "10.244.1.10", steps))
  _run(path)

# --- Where a `proxy to` by name may connect onward from -----------------------

def test_the_onward_guard_is_what_the_node_masquerades():
  cfg = translate.Config(node_name="n1")
  g = translate.onward_guard(cfg, dual=True)
  # The cluster as the ipcache holds it: a map the pods' program loads
  # anyway, where the masquerade's own tables would be two more.
  assert "not pkt.dst_ip in ipcache" in g
  assert "not pkt.dst_ip6 in ipcache6" in g
  assert "cluster" not in g
  assert "169.254.0.0/16" in g and "127.0.0.0/8" in g
  assert "fe80::/10" in g and "::ffff:0.0.0.0/96" in g
  assert "ipcache6" not in translate.onward_guard(cfg, dual=False)
  v6_off = translate.Config(node_name="n1", masquerade6=False)
  assert "dst_ip6" not in translate.onward_guard(v6_off, dual=True)
  off = translate.Config(node_name="n1", masquerade=False, masquerade6=False)
  assert translate.onward_guard(off, dual=True) == ""

def _ranges(entries):
  """{prefix: identity} of a table's `prefix=identity` entries."""
  return dict((k, int(v)) for k, v in (e.split("=") for e in entries))

def test_the_ipcache_holds_every_range_the_masquerade_leaves_alone():
  # Where a `proxy to` by name is in force: every range of `cluster` and
  # `cluster6` (each node's pod range and addresses, `cluster-cidrs`)
  # is in the ipcache, so the guard excludes at least what the
  # masquerade does; a pod or node keeps its own identity.
  c = cluster(egress(policy=BY_NAME, tests=BY_NAME_TESTS))
  c.nodes["n1"].pod_cidr6 = "fd00:10:244:1::/64"
  c.nodes["n2"].pod_cidr6 = "fd00:10:244:2::/64"
  c.nodes["n2"].internal_ips6 = ("fc00::3",)
  cidrs = ("10.96.0.0/12", "fd00:96::/108", "192.168.50.7/32")
  p = tf.plan(c, l7=True, cluster_cidrs=cidrs)
  assert p.firewall_partial == {}
  v4, v6 = _ranges(p.tables["ipcache"]), _ranges(p.tables["ipcache6"])
  for r in p.tables["cluster"]:
    assert r in v4, r
  for r in p.tables["cluster6"]:
    assert r in v6, r
  assert v4["10.244.2.0/24"] == v4["10.96.0.0/12"] == ids.CLUSTER
  assert v4["192.168.50.7/32"] == ids.CLUSTER
  assert v6["fd00:10:244:2::/64"] == v6["fd00:96::/108"] == ids.CLUSTER
  # A node's address keeps its own entry, and a pod's.
  assert v4["172.18.0.3/32"] == ids.REMOTE_NODE
  assert v4["172.18.0.2/32"] == ids.HOST
  assert v6["fc00::3/128"] == ids.REMOTE_NODE
  assert v4["10.244.1.11/32"] == p.pod_idents["shop/web"]
  # No selector holds `cluster`: every policy reads it as world.
  for name, role in p.roles.items():
    if role in ("iso", "selector"):
      assert str(ids.CLUSTER) not in p.tables[name], name
  for name in ("pol_in", "pol_eg"):
    assert not any(e.split("/")[1] == str(ids.CLUSTER)
                   for e in p.tables[name])
  # Without a `proxy to` by name the ipcache is what it always was.
  for other in (cluster(egress()), tf.cluster()):
    q = tf.plan(other, l7=True, cluster_cidrs=cidrs)
    assert all(e.split("=")[1] != str(ids.CLUSTER)
               for e in q.tables["ipcache"])
  # Nor where it cannot hand connections over (no Layer 7).
  q = tf.plan(c, cluster_cidrs=cidrs)
  assert all(e.split("=")[1] != str(ids.CLUSTER)
             for e in q.tables["ipcache"])

def test_a_family_not_masqueraded_gets_no_ranges():
  c = cluster(egress(policy=BY_NAME, tests=BY_NAME_TESTS))
  c.nodes["n1"].pod_cidr6 = "fd00:10:244:1::/64"
  c.nodes["n2"].pod_cidr6 = "fd00:10:244:2::/64"
  p = tf.plan(c, l7=True, masquerade6=False)
  assert ids.CLUSTER in _ranges(p.tables["ipcache"]).values()
  assert ids.CLUSTER not in _ranges(p.tables["ipcache6"]).values()

def test_only_a_proxy_by_name_is_bounded_by_it():
  c = cluster(egress(policy=BY_NAME, tests=BY_NAME_TESTS))
  p = tf.plan(c, l7=True)
  by_name = _proxies(p.text)
  assert len(by_name) == 1 and "not pkt.dst_ip in ipcache" in by_name[0]
  analyzer.analyze(parser.parse(p.text))
  # By port alone: every connection it terminates goes to the proxy,
  # none onward from the node, so nothing bounds it (milestone 3).
  plain = _proxies(tf.plan(cluster(egress()), l7=True).text)
  assert plain and all("ipcache" not in x for x in plain)

def test_a_family_the_node_does_not_masquerade_is_said():
  c = cluster(egress(policy=BY_NAME, tests=BY_NAME_TESTS))
  p = tf.plan(c, l7=True, masquerade=False)
  why = p.firewall_partial["egress-proxy"]
  assert "hands over no IPv4 connection" in why
  # Still handed over where it can be: here nowhere, so its rule
  # terminates nothing.
  (rule,) = _proxies(p.text)
  assert firewall.NO_ONWARD in rule
  analyzer.analyze(parser.parse(p.text))
  # By port alone it is in force as before.
  assert tf.plan(cluster(egress()), l7=True,
                 masquerade=False).firewall_partial == {}

def _syn6(src, sport, dst="2001:db8::9", dport=443):
  return (f'tcp6(src_ip="{src}", dst_ip="{dst}", src_port={sport}, '
          f'dst_port={dport}, syn=true, seq=1000)')

@pytest.mark.parametrize("dual", [False, True])
@pytest.mark.parametrize("routing", ["native", "tunnel"])
def test_a_proxy_by_name_terminates_nothing_the_node_would_not_masquerade(
    tmp_path, dual, routing):
  # The coordinator's two bypasses: a pod B the rule's port reaches, and
  # the node's own services (kubelet on a node address, the metadata
  # service). Neither is terminated: decided as without the policy,
  # from web's own address. Only an address the node masquerades for
  # is. Nor is an address the ipcache knows no pod or node at, inside
  # a pod range or `cluster-cidrs`: the masquerade leaves those alone
  # too.
  # BY_NAME without its allow: nothing of the policy's own exempts the
  # cluster's addresses.
  policy = BY_NAME.replace("allow if pkt.dst_ip in [10.0.0.0/8]\n", "")
  assert "10.0.0.0/8" not in policy
  c = cluster(egress(policy=policy, tests=[]))
  addrs = ["10.244.1.11"]
  if dual:
    c.nodes["n1"].pod_cidr6 = "fd00:10:244:1::/64"
    c.nodes["n2"].pod_cidr6 = "fd00:10:244:2::/64"
    c.nodes["n2"].internal_ips6 = ("fc00::3",)
    c.pods["shop/web"].ip6 = "fd00:10:244:1::11"
    c.pods["other/sshd"].ip6 = "fd00:10:244:2::10"
    addrs.append("fd00:10:244:1::11")
  # A pod outside every pod range (another IPAM's): the ipcache holds
  # it, so it is not terminated either.
  c.pods["other/odd"] = model.Pod("other", "odd", labels={"app": "odd"},
                                  ip="192.168.77.5", node="n2",
                                  phase="Running")
  p = tf.plan(c, l7=True, routing=routing, drop_events=100,
              cluster_cidrs=("10.96.0.0/12", "fd00:96::/108"))
  assert p.firewall_partial == {}
  web = p.pod_idents["shop/web"]
  steps = [
    ("outside the cluster: terminated", _syn("10.244.1.11", 41000),
     "allow", "{ state: terminate }"),
    ("a pod on this node: not terminated, held for the drop by name",
     _syn("10.244.1.11", 41001, dst="10.244.1.10"), "allow",
     "{ state: pending }"),
    ("a pod on the other node: likewise",
     _syn("10.244.1.11", 41002, dst="10.244.2.10"), "allow",
     "{ state: pending }"),
    ("the other node's address: not terminated, held for the drop by "
     "name", _syn("10.244.1.11", 41003, dst="172.18.0.3"), "allow",
     "{ state: pending }"),
    ("the metadata service", _syn("10.244.1.11", 41004,
                                  dst="169.254.169.254"), "allow",
     "{ state: pending }"),
    ("loopback's range", _syn("10.244.1.11", 41005, dst="127.0.0.9"),
     "allow", "{ state: pending }"),
    ("an address of the other node's pod range no pod holds",
     _syn("10.244.1.11", 41006, dst="10.244.2.99"), "allow",
     "{ state: pending }"),
    ("an address of cluster-cidrs with no endpoint",
     _syn("10.244.1.11", 41007, dst="10.96.7.7"), "allow",
     "{ state: pending }"),
    ("a pod outside every pod range",
     _syn("10.244.1.11", 41008, dst="192.168.77.5"), "allow",
     "{ state: pending }"),
  ]
  if dual:
    src6 = "fd00:10:244:1::11"
    steps += [
      ("IPv6 outside the cluster: terminated", _syn6(src6, 42000),
       "allow", "{ state: terminate }"),
      ("an IPv6 pod on the other node", _syn6(src6, 42001,
                                              dst="fd00:10:244:2::10"),
       "allow", "{ state: pending }"),
      ("an IPv6 address of a pod range no pod holds",
       _syn6(src6, 42002, dst="fd00:10:244:2::99"), "allow",
       "{ state: pending }"),
      ("the other node's IPv6 address", _syn6(src6, 42003, dst="fc00::3"),
       "allow", "{ state: pending }"),
      ("an IPv6 address of cluster-cidrs", _syn6(src6, 42004,
                                                 dst="fd00:96::7"),
       "allow", "{ state: pending }"),
      ("IPv6 link-local", _syn6(src6, 42005, dst="fe80::1"), "allow",
       "{ state: pending }"),
    ]
  path = tmp_path / "web.pkt"
  path.write_text(_case(p, web, addrs, steps))
  _run(path)
