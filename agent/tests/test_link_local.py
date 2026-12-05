"""What a pod and its node say to each other over IPv6 on the link, which
no NetworkPolicy check refuses: the agent's own text through fwl's three
oracles.

docs/kubernetes.md, "What NetworkPolicy does not refuse". Duplicate-
address detection, neighbour and router solicitation, neighbour and
router advertisement and MLDv2 reports between a pod and the node pass
the sender's egress check and the receiver's ingress check whatever
isolates the pod -- a NetworkPolicy, an FQDNPolicy, or `init` before the
agent has labelled it. Only those: anything else to a link-local or
multicast address is judged as before. Before the exemption every one of
them from or to an isolated pod was a drop and a drop event
(`:: -> ff02::1:ff05:f39/icmp6  policy demo/-`).
"""

import json
import textwrap

import pytest

from f_agent import fqdn
from f_agent import identity as ids
from f_agent import model
from f_agent import translate

from fwl import bpf_runner, pkt
from fwl import runner as fwl_runner

WEB4, WEB6 = "10.244.1.10", "fd00:10:244:1::10"
CLI4, CLI6 = "10.244.1.11", "fd00:10:244:1::11"
NEW4, NEW6 = "10.244.1.12", "fd00:10:244:1::12"

def cluster(dual=True):
  """One node; `web` isolated for ingress by a NetworkPolicy, `client`
  for egress by a NetworkPolicy and an FQDNPolicy, as the kind
  quickstart leaves them."""
  c = model.Cluster()
  c.nodes["a"] = model.Node("a", ("10.0.0.2",), "10.244.1.0/24")
  if dual:
    c.nodes["a"].pod_cidr6 = "fd00:10:244:1::/64"
  c.namespaces["demo"] = model.Namespace(
    "demo", {"kubernetes.io/metadata.name": "demo"})
  c.pods["demo/web"] = model.Pod(
    "demo", "web", labels={"app": "web"}, ip=WEB4, node="a",
    phase="Running", ip6=WEB6 if dual else "")
  c.pods["demo/client"] = model.Pod(
    "demo", "client", labels={"app": "client"}, ip=CLI4, node="a",
    phase="Running", ip6=CLI6 if dual else "")
  c.policies["demo/web-from-frontend"] = model.Policy(
    "demo", "web-from-frontend", {
      "podSelector": {"matchLabels": {"app": "web"}},
      "ingress": [{"from": [{"podSelector": {
        "matchLabels": {"role": "frontend"}}}],
                   "ports": [{"protocol": "TCP", "port": 80}]}]})
  c.policies["demo/client-to-cluster"] = model.Policy(
    "demo", "client-to-cluster", {
      "podSelector": {"matchLabels": {"app": "client"}},
      "policyTypes": ["Egress"],
      "egress": [{"to": [{"namespaceSelector": {}}]}]})
  c.fqdn_policies["demo/client-to-example-com"] = fqdn.FQDNPolicy(
    "demo", "client-to-example-com", {
      "podSelector": {"matchLabels": {"app": "client"}},
      "egress": [{"names": ["example.com"],
                  "ports": [{"protocol": "TCP", "port": 80}]}]})
  return c

def plan(routing="native", dual=True):
  cfg = translate.Config(node_name="a", routing=routing, nodeports=True,
                         drop_events=100)
  return translate.translate(cluster(dual), ids.Allocator(), cfg)

# (name, pod, hook, builder, verdict). `pod` is the endpoint the hook
# runs for: web, client, or `new`, a pod f-cni attached that the agent
# has not labelled (init). tc_ingress is what the pod sends, tc_egress
# what is delivered to it.
_NS = 'icmp6(src_ip="::", dst_ip="ff02::1:ff00:{}", type=135)'
_MLD = 'icmp6(src_ip="{}", dst_ip="ff02::16", type=143, hbh=true)'
CASES = [
  # What the pod sends, through its egress check.
  ("client's duplicate-address probe", "client", "tc_ingress",
   _NS.format(11), "allow"),
  ("client's router solicitation", "client", "tc_ingress",
   'icmp6(src_ip="fe80::2", dst_ip="ff02::2", type=133)', "allow"),
  ("client's neighbour solicitation of its gateway", "client",
   "tc_ingress", 'icmp6(src_ip="fe80::2", dst_ip="fe80::1", type=135)',
   "allow"),
  ("client's neighbour advertisement", "client", "tc_ingress",
   'icmp6(src_ip="fe80::2", dst_ip="fe80::1", type=136)', "allow"),
  ("client's MLDv2 report", "client", "tc_ingress",
   _MLD.format("fe80::2"), "allow"),
  ("a new pod's duplicate-address probe", "new", "tc_ingress",
   _NS.format(12), "allow"),
  ("a new pod's MLDv2 report", "new", "tc_ingress",
   _MLD.format("fe80::3"), "allow"),
  # What the node sends the pod, through its ingress check.
  ("the node's duplicate-address probe to web", "web", "tc_egress",
   _NS.format(10), "allow"),
  ("the node's MLDv2 report to web", "web", "tc_egress",
   _MLD.format("fe80::1"), "allow"),
  ("the node's MLDv2 report before it has an address", "web",
   "tc_egress", _MLD.format("::"), "allow"),
  ("the node's neighbour solicitation of web", "web", "tc_egress",
   'icmp6(src_ip="fe80::1", dst_ip="fe80::2", type=135)', "allow"),
  ("the node's neighbour advertisement to web", "web", "tc_egress",
   'icmp6(src_ip="fe80::1", dst_ip="ff02::1", type=136)', "allow"),
  ("a router advertisement to web", "web", "tc_egress",
   'icmp6(src_ip="fe80::1", dst_ip="ff02::1", type=134)', "allow"),
  ("the node's duplicate-address probe to a new pod", "new",
   "tc_egress", _NS.format(12), "allow"),
  # And nothing else: the controls, which the exemption must not admit.
  # Not a policy's: the zone's source check lets `::` send a neighbour
  # solicitation and nothing else (docs/FWL_V04_SPEC.md, "Source
  # addresses"), so a pod's report from `::` is its drop, counted as
  # spoofed. The node's, above, meets no source check.
  ("client's MLDv2 report before it has an address", "client",
   "tc_ingress", _MLD.format("::"), "drop"),
  ("client's UDP to a link-local multicast group", "client",
   "tc_ingress",
   'udp6(src_ip="fe80::2", dst_ip="ff02::1", src_port=5353, '
   'dst_port=5353)', "drop"),
  ("client's TCP to the node's link-local address", "client",
   "tc_ingress",
   'tcp6(src_ip="fe80::2", dst_ip="fe80::1", src_port=1, dst_port=10250, '
   'syn=true)', "drop"),
  # From the pod the type is not read (translate.LINK_FROM_POD): any
  # ICMPv6 to the link passes, and reaches the node alone.
  ("client's echo request to the node's link-local address", "client",
   "tc_ingress", 'icmp6(src_ip="fe80::2", dst_ip="fe80::1", type=128)',
   "allow"),
  ("client's neighbour solicitation of a routed address", "client",
   "tc_ingress",
   f'icmp6(src_ip="{CLI6}", dst_ip="2001:db8::1", type=135)', "drop"),
  ("client's TCP to the MLDv2 routers' group", "client", "tc_ingress",
   'tcp6(src_ip="fe80::2", dst_ip="ff02::16", src_port=1, dst_port=2, '
   'syn=true)', "drop"),
  ("client's UDP to the MLDv2 routers' group", "client", "tc_ingress",
   'udp6(src_ip="fe80::2", dst_ip="ff02::16", src_port=1, dst_port=2)',
   "drop"),
  ("a new pod's UDP to the node", "new", "tc_ingress",
   f'udp6(src_ip="{NEW6}", dst_ip="fe80::1", src_port=1, dst_port=53)',
   "drop"),
  ("a router solicitation to web", "web", "tc_egress",
   'icmp6(src_ip="fe80::1", dst_ip="ff02::2", type=133)', "drop"),
  ("UDP from the node's link-local address to web", "web", "tc_egress",
   'udp6(src_ip="fe80::1", dst_ip="fe80::2", src_port=1, dst_port=80)',
   "drop"),
  ("a neighbour solicitation from afar to web", "web", "tc_egress",
   f'icmp6(src_ip="2001:db8::1", dst_ip="{WEB6}", type=135)', "drop"),
]

# The cases the exemption decides: red without it.
EXEMPT = [c[0] for c in CASES if c[4] == "allow"]
assert len(EXEMPT) == 15

def _case_text(p, name, who, hook, builder, verdict):
  """One .pkt case over the agent's text: a sequence of one step, which
  seeds the tables its hook's object reads (runner's merged tables)."""
  ident = ids.INIT if who == "new" else p.pod_idents[f"demo/{who}"]
  addrs = {"web": (WEB4, WEB6), "client": (CLI4, CLI6),
           "new": (NEW4, NEW6)}[who]
  # The tables the pods' hooks read; the uplink's are another object's.
  tables = {n: sorted(v) for n, v in p.tables.items()
            if n in ("ipcache", "ipcache6", "iso_in", "iso_eg", "pol_in",
                     "pol_eg", "fqdn_names", "dns_servers",
                     "dns_servers6")}
  body = textwrap.indent(p.text, "  ")
  tdata = "\n".join(f"  {n}: {json.dumps(v)}" for n, v in tables.items())
  return f"""name: {json.dumps(name)}
source_fw: |
{body}
hook: {hook}
ingress_zone: pods
endpoint_addrs: {json.dumps(list(addrs))}
endpoint_ident: {ident}
table_data:
{tdata}
sequence:
  - name: {json.dumps(name)}
    builder: {builder}
    expected: {{ bpf_action: {verdict} }}
"""

def _run(tmp_path, p, case, bpf=True):
  name, who, hook, builder, verdict = case
  path = tmp_path / "case.pkt"
  path.write_text(_case_text(p, name, who, hook, builder, verdict))
  result = fwl_runner.run_case(pkt.load(path), bpf=bpf)
  return {o.name: (o.status, o.detail) for o in result.oracles}

@pytest.mark.parametrize("routing", ["native", "tunnel"])
@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
def test_the_agents_text_through_three_oracles(tmp_path, routing, case):
  statuses = _run(tmp_path, plan(routing), case)
  assert statuses["spec"][0] == "pass", statuses
  assert statuses["interpreter"][0] == "pass", statuses
  if bpf_runner._can_load_bpf():
    assert statuses["bpf"][0] == "pass", statuses

@pytest.mark.parametrize("name", EXEMPT)
def test_without_the_exemption_each_is_dropped(tmp_path, monkeypatch,
                                               name):
  # The planted defect: the text as it was before. Every case the
  # exemption decides must go red, in the interpreter and in the object.
  monkeypatch.setattr(translate, "LINK_FROM_POD", ())
  monkeypatch.setattr(translate, "LINK_TO_POD", ())
  case = next(c for c in CASES if c[0] == name)
  statuses = _run(tmp_path, plan(), case)
  assert statuses["interpreter"][0] == "fail", statuses
  if bpf_runner._can_load_bpf():
    assert statuses["bpf"][0] == "fail", statuses

def test_the_exemption_is_in_the_two_isolation_checks():
  text = plan().text
  egress = text.split("drop if pkt.endpoint in iso_eg", 1)[1]
  egress = egress.split("\n  )", 1)[0]
  for term in translate.LINK_FROM_POD:
    assert term in egress
  ingress = text.split("drop if pkt.endpoint in iso_in", 1)[1]
  ingress = ingress.split("\n  )", 1)[0]
  for term in translate.LINK_TO_POD:
    assert term in ingress
  # Not the destination's ingress check at the sender: a multicast or
  # link-local destination is world there, which nothing isolates.
  at_sender = text.split("drop if ident(pkt.dst_ip6, ipcache6) in iso_in",
                         1)[1].split("\n  )", 1)[0]
  assert "ff02::" not in at_sender

def test_an_ipv4_text_is_what_it_was():
  text = plan(dual=False).text
  assert "pkt.dst_ip6" not in text
  assert "icmp6" not in text

def test_what_the_node_sends_its_pod_is_neighbour_discovery_alone():
  # Never a redirect or an MLD query, and no solicitation of a router
  # from a pod.
  assert "[134, 135, 136]" in translate.LINK_TO_POD[0]

def test_each_term_is_held_to_the_link():
  for term in translate.LINK_FROM_POD + translate.LINK_TO_POD:
    assert ("pkt.dst_ip6 in [ff02::/16, fe80::/10]" in term
            or "pkt.dst_ip6 == ff02::16" in term), term
