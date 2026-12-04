"""FQDNPolicy: names, classes, how it combines with NetworkPolicy, and
the agent's own text through all three of fwl's oracles.

docs/kubernetes.md, "Egress to DNS names". An FQDNPolicy is an egress
policy whose peers are names: its pods are isolated for egress as an
egress NetworkPolicy isolates them, may always ask the DNS Service,
and reach an address while the answer that named it lasts. The
agent's part is the tables (names and their classes, the policy
table's entries, the servers whose answers are believed) and the text
that observes and reads; the datapath learns.
"""

import itertools
import json
import pathlib
import textwrap

import pytest

from f_agent import explain
from f_agent import fqdn
from f_agent import identity as ids
from f_agent import kube
from f_agent import model
from f_agent import reconcile
from f_agent import stale
from f_agent import translate

from fwl import bpf_runner, pkt, table_entries
from fwl import runner as fwl_runner

DNS_IP = "10.244.1.53"


def cluster(*fqdn_specs, policies=(), dual=False):
  """Two nodes; a client and a bystander in `shop`; CoreDNS behind
  kube-system/kube-dns; one FQDNPolicy per spec."""
  c = model.Cluster()
  c.nodes["a"] = model.Node("a", ("10.0.0.2",), "10.244.1.0/24")
  c.nodes["b"] = model.Node("b", ("10.0.0.3",), "10.244.2.0/24")
  if dual:
    c.nodes["a"].pod_cidr6 = "fd00:10:244:1::/64"
    c.nodes["b"].pod_cidr6 = "fd00:10:244:2::/64"
  c.namespaces["shop"] = model.Namespace(
    "shop", {"kubernetes.io/metadata.name": "shop"})
  c.namespaces["kube-system"] = model.Namespace(
    "kube-system", {"kubernetes.io/metadata.name": "kube-system"})
  c.pods["shop/cli"] = model.Pod(
    "shop", "cli", labels={"app": "cli"}, ip="10.244.1.10", node="a",
    phase="Running", ip6="fd00:10:244:1::10" if dual else "")
  c.pods["shop/other"] = model.Pod(
    "shop", "other", labels={"app": "other"}, ip="10.244.1.11", node="a",
    phase="Running")
  c.pods["kube-system/coredns"] = model.Pod(
    "kube-system", "coredns", labels={"k8s-app": "kube-dns"}, ip=DNS_IP,
    node="a", phase="Running")
  c.services["kube-system/kube-dns"] = model.Service(
    "kube-system", "kube-dns", cluster_ips=("10.96.0.10",))
  c.slices["kube-system/kube-dns-1"] = model.EndpointSlice(
    "kube-system", "kube-dns-1", service="kube-dns",
    endpoints=(model.Endpoint(DNS_IP),))
  for i, spec in enumerate(fqdn_specs):
    c.fqdn_policies[f"shop/f{i}"] = fqdn.FQDNPolicy("shop", f"f{i}", spec)
  for p in policies:
    c.policies[f"{p.namespace}/{p.name}"] = p
  return c


def plan(c, node="a", **config):
  return translate.translate(c, ids.Allocator(),
                             translate.Config(node_name=node, **config))


def spec(names, ports=None, app="cli"):
  rule = {"names": list(names)}
  if ports is not None:
    rule["ports"] = ports
  return {"podSelector": {"matchLabels": {"app": app}}, "egress": [rule]}


class TestNames:
  """Patterns, and which classes a pattern covers."""

  @pytest.mark.parametrize("text,want", [
    ("www.example.com", "www.example.com"),
    ("WWW.Example.COM.", "www.example.com"),
    ("*.example.com", "*.example.com"),
    ("*", "*"),
    ("_sip._tcp.example.com", "_sip._tcp.example.com"),
    ("a..b", None), ("*.*.b", None), ("w*w.b", None), ("", None),
    ("a." + "b" * 64, None), (7, None),
  ])
  def test_patterns(self, text, want):
    assert fqdn.parse_pattern(text) == want

  def test_the_agent_and_fwl_accept_the_same_names(self):
    for text in ("www.example.com", "*.example.com", "*", "a..b",
                 "*.*.b", "w*w.b", "x-y_z.c", "a." + "b" * 64,
                 ".".join(["abcdefgh"] * 29)):
      try:
        theirs = table_entries.parse_fqdn_key(text)
      except table_entries.EntryError:
        theirs = None
      assert fqdn.parse_pattern(text) == theirs, text

  def test_covering_is_exactly_what_the_trie_classes(self):
    # For every set of patterns the table might hold and every name: a
    # pod allowed pattern Q is admitted for the class the trie gives
    # the name (its most specific entry) exactly when Q allows the name.
    pats = ["www.example.com", "*.example.com", "*", "*.a.example.com",
            "a.example.com", "example.com", "*.com"]
    names = ["www.example.com", "a.example.com", "b.a.example.com",
             "example.com", "x.com", "x.org", "c.b.a.example.com"]

    def allows(q, name):
      if q == "*" or q == name:
        return True
      return q.startswith("*.") and name.endswith(q[1:])

    for k in range(1, len(pats) + 1):
      for table in itertools.combinations(pats, k):
        es = [table_entries.Entry(p, i + 1) for i, p in enumerate(table)]
        for name in names:
          hit = table_entries.fqdn_match(es, name)
          if hit is None:
            continue
          for q in table:
            admitted = fqdn.covers(q, hit.key)
            assert admitted == allows(q, name), (table, name, q, hit.key)


class TestTranslation:
  """What an FQDNPolicy writes, and what it changes in the text."""

  def test_no_fqdn_policy_is_the_text_there_was(self):
    c = cluster()
    p = plan(c)
    assert "fqdn" not in p.text and "observe" not in p.text
    assert not any(n.startswith(("fqdn_", "dns_servers")) for n in p.tables)
    cfg = translate.Config(node_name="a")
    assert p.text == translate.render(cfg, sizes=dict(p.sizes))

  def test_the_tables(self):
    p = plan(cluster(spec(["www.example.com", "*.example.com"],
                          [{"port": 443}])))
    cli = p.pod_idents["shop/cli"]
    dns = p.pod_idents["kube-system/coredns"]
    cls = {e.split("=")[0]: int(e.split("=")[1])
           for e in p.tables["fqdn_names"]}
    assert set(cls) == {"www.example.com", "*.example.com"}
    assert all(fqdn.is_class(c) for c in cls.values())
    assert p.roles["fqdn_names"] == "names"
    assert p.tables["dns_servers"] == {f"{DNS_IP}/32", "10.96.0.10/32"}
    assert p.tables["pol_eg"] == {
      f"{cli}/{cls['www.example.com']}/tcp/443",
      f"{cli}/{cls['*.example.com']}/tcp/443",
      f"{cli}/{dns}/udp/53", f"{cli}/{dns}/tcp/53"}
    assert str(cli) in p.tables["iso_eg"]
    assert str(p.pod_idents["shop/other"]) not in p.tables["iso_eg"]
    assert not p.warnings

  def test_the_text_observes_and_reads(self):
    text = plan(cluster(spec(["www.example.com"]))).text
    assert "kind = fqdn" in text and "kind = dns" in text
    egress = text[text.index("@tc_egress(pods)"):]
    observe = egress.index("observe dns_responses into fqdn_resolved if "
                           "conntrack(pkt).state == established and "
                           "(pkt.src_ip in dns_servers)")
    # Before the established flows are let through: a response is one.
    assert observe < egress.index("allow if conntrack(pkt).state")
    ingress = text[text.index("@tc_ingress(pods)"):text.index(
      "@tc_egress(pods)")]
    assert ("(pkt.endpoint, ident(pkt.dst_ip, fqdn_resolved)) in pol_eg"
            in ingress)

  def test_dual_stack_reads_and_trusts_both_families(self):
    text = plan(cluster(spec(["www.example.com"]), dual=True)).text
    assert "(pkt.endpoint, ident(pkt.dst_ip6, fqdn_resolved)) in pol_eg" in (
      text)
    assert "pkt.src_ip6 in dns_servers6" in text

  def test_a_policy_change_is_entries_not_a_compile(self):
    a = plan(cluster(spec(["www.example.com"])))
    b = plan(cluster(spec(["*.example.org", "x.example.net"],
                          [{"port": 80}, {"port": 53, "protocol": "UDP"}])))
    assert a.text == b.text
    assert a.tables["pol_eg"] != b.tables["pol_eg"]

  def test_the_ttl_bounds_are_the_config(self):
    text = plan(cluster(spec(["x.y"])), fqdn_ttl_min=5,
                fqdn_ttl_max=600).text
    assert "  ttl = 600\n  ttl_min = 5\n" in text

  def test_a_wildcard_admits_the_classes_it_covers(self):
    p = plan(cluster(spec(["*.example.com"]),
                     spec(["www.example.com"], app="other")))
    cls = {e.split("=")[0]: e.split("=")[1] for e in p.tables["fqdn_names"]}
    cli = p.pod_idents["shop/cli"]
    other = p.pod_idents["shop/other"]
    # The trie classes www.example.com by its own entry, which the
    # wildcard covers: cli is admitted for both classes, other for one.
    assert f"{cli}/{cls['www.example.com']}/any" in p.tables["pol_eg"]
    assert f"{cli}/{cls['*.example.com']}/any" in p.tables["pol_eg"]
    assert f"{other}/{cls['*.example.com']}/any" not in p.tables["pol_eg"]

  def test_a_network_policy_beside_it_adds(self):
    np = model.Policy("shop", "web", {
      "podSelector": {"matchLabels": {"app": "cli"}},
      "policyTypes": ["Egress"],
      "egress": [{"to": [{"ipBlock": {"cidr": "192.0.2.0/24"}}],
                  "ports": [{"port": 8080}]}]})
    p = plan(cluster(spec(["www.example.com"], [{"port": 443}]),
                     policies=[np]))
    cli = p.pod_idents["shop/cli"]
    eg = p.tables["pol_eg"]
    assert any(e.startswith(f"{cli}/") and e.endswith("/tcp/8080")
               for e in eg)
    assert any(e.startswith(f"{cli}/") and e.endswith("/tcp/443")
               for e in eg)

  def test_names_that_are_not_names_are_said(self):
    p = plan(cluster(spec(["a..b", "ok.example.com"]),
                     {"podSelector": {}, "egress": [{"names": []}]},
                     spec(["x.y"], [{"port": "http"}])))
    assert any("'a..b' is not a DNS name" in w for w in p.warnings)
    assert any("no names" in w for w in p.warnings)
    assert any("named port" in w for w in p.warnings)
    # A policy with nothing it allows still isolates its pods, as an
    # egress NetworkPolicy with no rules does, and lets them ask DNS.
    assert str(p.pod_idents["shop/other"]) in p.tables["iso_eg"]

  def test_no_dns_backend_is_said(self):
    c = cluster(spec(["x.y"]))
    c.slices.clear()
    p = plan(c)
    assert any("has no backends" in w for w in p.warnings)

  def test_upstreams_are_trusted(self):
    p = plan(cluster(spec(["x.y"])), dns_upstream=("172.18.0.1",
                                                   "fd00::1"), ipv6=True)
    assert "172.18.0.1/32" in p.tables["dns_servers"]

  def test_classes_are_kept_and_forgotten(self):
    alloc = ids.Allocator()
    cfg = translate.Config(node_name="a")
    one = translate.translate(cluster(spec(["a.example.com"])), alloc, cfg)
    two = translate.translate(
      cluster(spec(["a.example.com", "b.example.com"])), alloc, cfg)
    assert set(one.tables["fqdn_names"]) < set(two.tables["fqdn_names"])
    translate.translate(cluster(), alloc, cfg)
    assert not any(k.startswith("fqdn:") for k in alloc._ids)


class TestTheAgentsPlumbing:
  """Reconcile, stale reporting, the optional informer, the manifest."""

  def test_names_entries_as_fd_prints_them(self):
    assert reconcile._norm("names", "WWW.Example.COM.=7") == (
      "www.example.com", 7)
    assert reconcile._norm("names", "*.example.com 4026531840") == (
      "*.example.com", 4026531840)
    assert "names" in reconcile._VALUED

  def test_an_fqdn_policy_not_in_force_gets_its_event(self):
    posted = []

    class Stats:
      def set(self, *a):
        pass

    h = stale.PolicyHealth(Stats(), "a",
                           post=lambda ns, e: posted.append(e))
    c = cluster(spec(["x.y"]))
    h.observe(c, True)
    c.fqdn_policies["shop/f0"] = fqdn.FQDNPolicy("shop", "f0",
                                                 spec(["z.y"]))
    affected = h.observe(c, False, "tables_refused", "full")
    assert affected == ["fqdn:shop/f0"]
    ev = [e for e in posted if e["reason"] == "FQDNPolicyNotEnforced"]
    assert ev and ev[0]["involvedObject"] == {
      "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FQDNPolicy",
      "namespace": "shop", "name": "f0"}

  def test_a_cluster_without_the_crd_has_none(self):
    class Client:
      def __init__(self):
        self.calls = 0

      def get(self, path, params):
        self.calls += 1
        raise kube.ApiError(404, "not found")

    got = []
    inf = kube.Informer(Client(), fqdn.API_PATH, "fqdnpolicies", got.append,
                        optional=True, backoff=(0.01, 0.05))
    inf.start()
    assert inf.synced.wait(2)
    inf.stop_event.set()
    inf.join(2)
    assert got[0] == ("sync", "fqdnpolicies", [])

  def test_a_required_collection_is_not_empty_on_404(self):
    class Client:
      def get(self, path, params):
        raise kube.ApiError(404, "not found")

    inf = kube.Informer(Client(), "/x", "pods", lambda e: None,
                        backoff=(0.01, 0.05))
    inf.start()
    assert not inf.synced.wait(0.3)
    inf.stop_event.set()
    inf.join(2)

  def test_the_manifest_defines_the_crd_and_lets_the_agent_read_it(self):
    yaml = pytest.importorskip("yaml")
    path = (pathlib.Path(__file__).resolve().parents[2] / "deploy" / "k8s"
            / "f-cni.yaml")
    docs = [d for d in yaml.safe_load_all(path.read_text()) if d]
    crd = next(d for d in docs if d["kind"] == "CustomResourceDefinition")
    assert crd["metadata"]["name"] == f"{fqdn.PLURAL}.{fqdn.GROUP}"
    assert crd["spec"]["versions"][0]["name"] == fqdn.VERSION
    role = next(d for d in docs if d["kind"] == "ClusterRole")
    assert any(fqdn.GROUP in r["apiGroups"] and "fqdnpolicies"
               in r["resources"] and "watch" in r["verbs"]
               for r in role["rules"])
    ds = next(d for d in docs if d["kind"] == "DaemonSet")
    agent = next(c for c in ds["spec"]["template"]["spec"]["containers"]
                 if c["name"] == "agent")
    env = {e["name"] for e in agent["env"]}
    assert {"F_DNS_SERVICE", "F_DNS_UPSTREAM", "F_FQDN_TTL_MIN",
            "F_FQDN_TTL_MAX"} <= env

  def test_the_api_object(self):
    obj = {"metadata": {"namespace": "shop", "name": "p"},
           "spec": spec(["x.y"])}
    p = fqdn.FQDNPolicy.from_api(json.loads(json.dumps(obj)))
    assert p.key == "shop/p" and p.spec["egress"][0]["names"] == ["x.y"]


class TestExplain:
  """`f-agent explain` names FQDNPolicies and says what it cannot see."""

  def _ex(self):
    c = cluster(spec(["www.example.com"], [{"port": 443}]))
    return c, explain.Explainer(c, explain.model_views(
      c, translate.Config()))

  def test_an_unresolved_name_is_refused_by_the_fqdn_policy(self):
    c, ex = self._ex()
    rep = ex.explain(explain.resolve(c, ["pod", "shop/cli"]),
                     explain.resolve(c, ["192.0.2.10:443/tcp"]))
    assert rep.verdict == "dropped"
    data = next(ch["policy"] for h in rep.legs[0].hops for ch in h.checks
                if ch.get("policy", {}).get("isolated"))
    assert data["isolated_by"] == ["FQDNPolicy shop/f0"]
    assert any("What DNS has told the pods is not modelled" in w
               for w in ex.caveats())
    # The answer rests on DNS, and the headline says so, not DROPPED.
    assert rep.headline == (
      "DEPENDS on DNS: shop/cli may send to 192.0.2.10 on tcp/443 only "
      "if a DNS answer it holds gives 192.0.2.10 for www.example.com "
      "(FQDNPolicy shop/f0); explain cannot see the pod's DNS answers "
      "and reads it as dropped")
    assert "as here" not in rep.headline
    assert rep.depends_on_dns == [{"policy": "shop/f0", "rule": "egress[0]",
                                   "pattern": "www.example.com"}]

  def test_a_cluster_address_does_not_depend_on_dns(self):
    """A node's address is none a DNS name gave a pod: the headline is
    the plain drop, not DEPENDS on DNS."""
    c, ex = self._ex()
    node = next(iter(c.nodes.values()))
    rep = ex.explain(explain.resolve(c, ["pod", "shop/cli"]),
                     explain.resolve(c, [f"{node.internal_ips[0]}:443/tcp"]))
    assert rep.verdict == "dropped" and not rep.depends_on_dns
    assert rep.headline.startswith("DROPPED by FQDNPolicy shop/f0 "
                                   "(egress of shop/cli)"), rep.headline

  def test_a_name_asked_for_and_allowed_depends_on_dns(self):
    c, ex = self._ex()
    dst = explain.resolve(c, ["www.example.com:443/tcp"], names=True,
                          resolver=lambda n, f: "192.0.2.10")
    rep = ex.explain(explain.resolve(c, ["pod", "shop/cli"]), dst)
    assert rep.headline.startswith(
      "DEPENDS on DNS: shop/cli may send to www.example.com (192.0.2.10) "
      "on tcp/443 only if a DNS answer it holds gives 192.0.2.10 for "
      "www.example.com (FQDNPolicy shop/f0)"), rep.headline

  def test_a_name_no_fqdn_policy_allows_is_a_plain_drop(self):
    """`--to example.org` where only www.example.com is allowed: no DNS
    answer could admit it, so explain does not say it depends on one."""
    c, ex = self._ex()
    dst = explain.resolve(c, ["example.org:443/tcp"], names=True,
                          resolver=lambda n, f: "192.0.2.77")
    rep = ex.explain(explain.resolve(c, ["pod", "shop/cli"]), dst)
    assert rep.verdict == "dropped" and not rep.depends_on_dns
    assert rep.headline == (
      "DROPPED by FQDNPolicy shop/f0 (egress of shop/cli): example.org "
      "(192.0.2.77) on tcp/443 is allowed by none of its rules "
      "(example.org is none of the names it allows on tcp/443: "
      "www.example.com)"), rep.headline

  def test_a_port_no_fqdn_policy_allows_is_dropped(self):
    c, ex = self._ex()
    rep = ex.explain(explain.resolve(c, ["pod", "shop/cli"]),
                     explain.resolve(c, ["192.0.2.10:80/tcp"]))
    assert rep.verdict == "dropped" and not rep.depends_on_dns
    assert rep.headline == (
      "DROPPED by FQDNPolicy shop/f0 (egress of shop/cli): 192.0.2.10 on "
      "tcp/80 is allowed by none of its rules")

  def test_dns_is_admitted_by_the_fqdn_policy(self):
    c, ex = self._ex()
    rep = ex.explain(explain.resolve(c, ["pod", "shop/cli"]),
                     explain.resolve(c, [f"{DNS_IP}:53/udp"]))
    assert rep.verdict == "allowed", explain.format_report(rep)
    data = next(ch["policy"] for h in rep.legs[0].hops for ch in h.checks
                if ch.get("policy", {}).get("entry"))
    assert data["admitted_by"] == ["FQDNPolicy shop/f0 (DNS)"]

  def test_a_class_is_described_by_its_name(self):
    c, ex = self._ex()
    view = next(iter(ex.views.values()))
    prov = explain._provenance(view, c)
    cls = next(int(e.split("=")[1]) for e in view.tables["fqdn_names"])
    assert "www.example.com" in prov.describe(cls)
    cli = view.pod_idents["shop/cli"]
    assert prov.admitting("pol_eg", f"{cli}/{cls}/tcp/443") == [
      "FQDNPolicy shop/f0 egress[0] (www.example.com)"]


# --- The agent's own text, through fwl's three oracles --------------------

def _case(routing, dual):
  """A sequence over the widest text the agent writes with an
  FQDNPolicy: nothing learned, the query, the answer, then the pod's
  connections."""
  c = cluster(spec(["www.example.com"], [{"port": 443}]), dual=dual)
  cfg = translate.Config(node_name="a", routing=routing, nodeports=True,
                         drop_events=100)
  p = translate.translate(c, ids.Allocator(), cfg)
  cli = p.pod_idents["shop/cli"]
  tables = {n: sorted(v) for n, v in p.tables.items()
            if n in ("ipcache", "ipcache6", "fqdn_names", "dns_servers",
                     "dns_servers6", "iso_eg", "pol_eg", "iso_in")}
  body = textwrap.indent(p.text, "  ")
  cli6 = "fd00:10:244:1::10"
  steps = [
    ("nothing learned", None,
     'tcp(src_ip="10.244.1.10", dst_ip="192.0.2.10", src_port=50001, '
     'dst_port=443, syn=true)', "drop"),
    ("the query", None,
     f'udp(src_ip="10.244.1.10", dst_ip="{DNS_IP}", src_port=40000, '
     'dst_port=53)', "allow"),
    ("a forged answer from elsewhere", "tc_egress",
     'udp(src_ip="203.0.113.53", dst_ip="10.244.1.10", src_port=53, '
     'dst_port=40000, dns_name="www.example.com", '
     'dns_answers="A 192.0.2.66 300")', "allow"),
    ("the answer", "tc_egress",
     f'udp(src_ip="{DNS_IP}", dst_ip="10.244.1.10", src_port=53, '
     'dst_port=40000, dns_name="www.example.com", '
     'dns_answers="A 192.0.2.10 300; AAAA 2001:db8::10 300")', "allow"),
    ("admitted", None,
     'tcp(src_ip="10.244.1.10", dst_ip="192.0.2.10", src_port=50002, '
     'dst_port=443, syn=true)', "allow"),
    ("not on another port", None,
     'tcp(src_ip="10.244.1.10", dst_ip="192.0.2.10", src_port=50003, '
     'dst_port=80, syn=true)', "drop"),
    ("not the forged address", None,
     'tcp(src_ip="10.244.1.10", dst_ip="192.0.2.66", src_port=50004, '
     'dst_port=443, syn=true)', "drop"),
  ]
  if dual:
    steps.append(
      ("admitted over IPv6", None,
       f'tcp6(src_ip="{cli6}", dst_ip="2001:db8::10", src_port=50005, '
       'dst_port=443, syn=true)', "allow"))
  steps.append(
    ("past the answer's TTL, refused", None,
     'tcp(src_ip="10.244.1.10", dst_ip="192.0.2.10", src_port=50006, '
     'dst_port=443, syn=true)', "drop"))
  seq = []
  for name, hook, builder, action in steps:
    lines = [f'  - name: "{name}"']
    if hook:
      lines.append(f"    hook: {hook}")
    if name.startswith("past"):
      lines.append("    advance: 301")
    lines += [f"    builder: {builder}",
              f"    expected: {{ bpf_action: {action} }}"]
    seq.append("\n".join(lines))
  addrs = '["10.244.1.10", "%s"]' % cli6 if dual else '["10.244.1.10"]'
  tdata = "\n".join(f"  {n}: {json.dumps(v)}" for n, v in tables.items())
  return f"""name: "the agent's text with an FQDNPolicy ({routing})"
source_fw: |
{body}
hook: tc_ingress
ingress_zone: pods
endpoint_addrs: {addrs}
endpoint_ident: {cli}
table_data:
{tdata}
sequence:
{chr(10).join(seq)}
"""


@pytest.mark.parametrize("routing", ["native", "tunnel"])
@pytest.mark.parametrize("dual", [False, True])
def test_the_agents_text_learns_admits_and_forgets(tmp_path, routing, dual):
  path = tmp_path / "case.pkt"
  path.write_text(_case(routing, dual))
  result = fwl_runner.run_case(pkt.load(path))
  statuses = {o.name: (o.status, o.detail) for o in result.oracles}
  assert statuses["interpreter"][0] == "pass", statuses
  if bpf_runner._can_load_bpf():
    assert statuses["bpf"][0] == "pass", statuses
