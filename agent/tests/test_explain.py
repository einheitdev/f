"""`f-agent explain`: the decision path, held to the reference and to BPF.

Three layers:

  * for every NetworkPolicy truth-table case, every pair of ends and
    every probe, explain's verdict is the reference's (oracle.py's
    independent NetworkPolicy semantics), its reply is delivered when
    the connection is allowed and comes back from the address the
    client connected to, and the provenance it gives -- the policies
    that isolate the refused pod, the NetworkPolicy rule whose entry
    admitted an isolated pod's packet -- is the reference's;
  * as root, the same questions replayed through the BPF objects
    compiled from each node's policy text, hook by hook, as fwl's
    three-oracle runner runs a sequence: every hook's verdict, its
    translations, and for every drop the rule the object records, must
    be what explain said (drop events on, so the objects name the rule);
  * the command around it: names, the local node's files, the output.

Each layer has planted defects that must turn it red.
"""

import dataclasses
import io
import ipaddress
import json
import pathlib
import re

import pytest

from fwl import bpf_runner
from fwl import pkt as fwl_pkt
from fwl import runner as fwl_runner

from f_agent import explain
from f_agent import identity as ids
from f_agent import oracle
from f_agent import translate

import test_oracle as truth

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")
CASES = truth.CASES

def cluster_of(case):
  """The case's cluster."""
  return oracle.cluster_from_doc(truth.case_doc(case))

def ends_of(cluster):
  """(oracle End, explain End) for every pod, the outside address and
  each node's own address."""
  out = []
  for end in truth.ends_of(cluster):
    if end.pod:
      words = ["pod", end.pod]
    elif end.node:
      words = ["node", end.node]
    else:
      words = ["ip", end.ip]
    out.append((end, explain.resolve(cluster, words)))
  return out

def questions(cluster):
  """Every (label, oracle src, oracle dst, explain src, explain dst,
  proto, port) the truth tables probe: each pair, and each pod to each
  Service ClusterIP."""
  ends = ends_of(cluster)
  out = []
  for proto, port in truth.PROBES:
    for os_, es in ends:
      for od, ed in ends:
        if os_ == od or (os_.pod is None and od.pod is None):
          continue
        out.append((f"{truth.name_of(os_)} -> {truth.name_of(od)} "
                    f"{proto}/{port}", os_, od, es, ed, proto, port))
    for vip, backend in truth.services_of():
      svc = next(s for s in cluster.services.values()
                 if vip in s.cluster_ips)
      for os_, es in ends:
        if os_.pod is None or os_ == backend:
          continue
        ed = explain.resolve(cluster, ["svc", f"{svc.key}:{port}/"
                                       f"{proto.lower()}"])
        out.append((f"{os_.pod} -> {vip} {proto}/{port}", os_, backend, es,
                    ed, proto, port))
  return out

def ref_admitting(ref, subject, other, ptype, proto, number):
  """The (policy key, "ingress[i]") rules of `subject`'s own policies
  that admit the connection, by the reference's semantics."""
  pod = ref.c.pods[subject.pod]
  field, peers_f = (("ingress", "from") if ptype == "Ingress"
                    else ("egress", "to"))
  target = subject if ptype == "Ingress" else other
  out = set()
  for pol in ref._policies(pod, ptype):
    for i, rule in enumerate(pol.spec.get(field) or []):
      rule = rule or {}
      peers = rule.get(peers_f) or []
      ports = rule.get("ports") or []
      if peers and not any(ref._peer_ok(p or {}, pol.namespace, other)
                           for p in peers):
        continue
      if ports and not any(ref._port_ok(q or {}, proto, number, target)
                           for q in ports):
        continue
      out.add(f"{pol.key} {field}[{i}]")
  return out

def _subject_end(check, src, dst):
  return src if check == "egress" else dst

def disagreements(case, config=None):
  """Every way explain differs from the reference on one case."""
  cluster = cluster_of(case)
  ref = oracle.Reference(cluster)
  views = explain.model_views(cluster, config or translate.Config())
  ex = explain.Explainer(cluster, views)
  bad = []
  for label, os_, od, es, ed, proto, port in questions(cluster):
    want = ref.allowed(os_, od, proto, port)
    rep = ex.explain(es, ed, proto.lower(), port)
    fwd = rep.legs[0]
    if fwd.delivered != want:
      bad.append(f"{label}: reference {want}, explain {fwd.outcome} "
                 f"({fwd.detail})")
      continue
    if want and rep.verdict != "allowed":
      bad.append(f"{label}: allowed, but {rep.verdict}: "
                 f"{rep.legs[-1].detail}")
    bad += provenance_errors(label, ref, rep, os_, od, proto, port)
    bad += headline_errors(label, rep)
  return bad

def headline_errors(label, rep):
  """Where the one-line answer says other than the report under it."""
  head, fwd = rep.headline, rep.legs[0]
  if rep.verdict == "allowed":
    if not head.startswith("ALLOWED"):
      return [f"{label}: allowed, headline {head!r}"]
    admitted = list(dict.fromkeys(
      a for h in fwd.hops for ch in h.checks
      for a in (ch.get("policy") or {}).get("admitted_by") or ()))
    if admitted and not head.endswith("; admitted by "
                                      + ", ".join(admitted)):
      return [f"{label}: admitted by {admitted}, headline {head!r}"]
    return []
  if fwd.delivered:
    return [] if head.startswith("REPLY") else [
      f"{label}: {rep.verdict}, headline {head!r}"]
  if not head.startswith("DROPPED "):
    return [f"{label}: dropped, headline {head!r}"]
  hop = fwd.hops[-1]
  data = next((ch["policy"] for ch in hop.checks if ch.get("matched")
               and (ch.get("policy") or {}).get("isolated")), None)
  if data is not None and not all(p in head for p in data["isolated_by"]):
    return [f"{label}: isolated by {data['isolated_by']}, headline "
            f"{head!r}"]
  return []

def provenance_errors(label, ref, rep, os_, od, proto, port):
  """Where explain's provenance differs from the reference's."""
  bad = []
  for hop in rep.legs[0].hops:
    for c in hop.checks:
      data = c.get("policy")
      if not data or not data["isolated"]:
        continue
      subject = _subject_end(data["check"], os_, od)
      if subject.pod is None:
        continue
      ptype = "Egress" if data["check"] == "egress" else "Ingress"
      pols = {p.key for p in ref._policies(ref.c.pods[subject.pod], ptype)}
      if set(data["isolated_by"]) != pols:
        bad.append(f"{label}: {data['check']} isolated by "
                   f"{data['isolated_by']}, reference {sorted(pols)}")
      other = od if subject is os_ else os_
      if data["entry"]:
        want = ref_admitting(ref, subject, other, ptype, proto, port)
        got = set(data["admitted_by"])
        if not got or not got <= want:
          bad.append(f"{label}: {data['check']} admitted by {sorted(got)} "
                     f"({data['entry']}), reference {sorted(want)}")
  drop = next((h for h in rep.legs[0].hops if h.verdict == "drop"), None)
  if drop is not None and drop.zone == "pods":
    kind = explain.meaning(drop.rule["text"])[0] if drop.rule else None
    if kind not in ("egress", "ingress", "ingress_at_sender"):
      bad.append(f"{label}: dropped by {drop.rule}, not a NetworkPolicy "
                 "check")
  return bad

# ---------------------------------------------------------------------------
# The truth tables, through the interpreter
# ---------------------------------------------------------------------------

def test_jsonable_writes_bytes_as_hex():
  value = {"payload": b"\x16\x03", "hops": [{"raw": bytearray(b"a")}],
           "port": 443}
  assert explain._jsonable(value) == {
    "payload": "1603", "hops": [{"raw": "61"}], "port": 443}
  json.dumps(explain._jsonable(value))

@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_explain_agrees_with_the_reference(case):
  bad = disagreements(case)
  assert not bad, "\n".join(bad[:40])

@pytest.mark.parametrize("case", [c for c in CASES if c["name"] in (
  "x egress only to y on tcp/80", "deny all ingress in x",
  "two policies on one pod are a union")], ids=lambda c: c["name"])
def test_explain_agrees_through_the_tunnel(case):
  # With a tunnel a pod on another node arrives as the identity its node
  # carried; explain follows it through both nodes' tunnel hooks.
  bad = disagreements(case, translate.Config(routing="tunnel"))
  assert not bad, "\n".join(bad[:40])

def test_a_named_drop_is_named_by_its_policy():
  case = next(c for c in CASES if c["name"] == "deny all ingress in x")
  cluster = cluster_of(case)
  ex = explain.Explainer(cluster, explain.model_views(
    cluster, translate.Config()))
  rep = ex.explain(explain.resolve(cluster, ["pod", "y/a"]),
                   explain.resolve(cluster, ["pod", "x/a:80/tcp"]))
  assert rep.verdict == "dropped"
  hop = rep.legs[0].hops[-1]
  assert (hop.node, hop.hook, hop.verdict) == ("n2", "tc_ingress", "drop")
  assert explain.meaning(hop.rule["text"])[0] == "ingress_at_sender"
  data = next(c["policy"] for c in hop.checks
              if c.get("policy", {}).get("isolated"))
  assert data["isolated_by"] == [p.key for p in cluster.policies.values()]
  assert data["missing"]["port"] == 80
  text = explain.format_report(rep)
  assert text.splitlines()[0] == (
    "DROPPED by NetworkPolicy x/deny-all (ingress of x/a): y/a on tcp/80 "
    "is in none of its from: rules")
  assert "isolated for ingress by" in text
  assert "forward: DROPPED at n2, sent by y/a" in text
  # The rule's text and the footer are -v's.
  assert "line " not in text and "what this rests on" not in text
  # So are the identity numbers and the policy tables (since 0.13).
  assert not re.search(r"\[\d+\]", text), text
  assert "pol_in" not in text and "pol_eg" not in text
  assert "no NetworkPolicy rule admits y/a on tcp/80" in text
  text = explain.format_report(rep, verbose=True)
  assert text.splitlines()[0] == rep.headline
  assert re.search(r"y/a \[\d+\]", text) and "no pol_in entry" in text
  assert "dropped at n2 pods tc_ingress, rule" in text
  assert "n2 pods tc_ingress (sent by y/a)" in text
  assert "what this rests on:" in text

def test_an_allowed_connection_says_what_admitted_it():
  c = _cluster()
  ex = explain.Explainer(c, explain.model_views(c, translate.Config()))
  svc = next(iter(c.services.values()))
  rep = ex.explain(explain.resolve(c, ["pod", "x/b"]),
                   explain.resolve(c, ["svc", f"{svc.key}:80/tcp"]))
  assert rep.headline.startswith(
    f"ALLOWED both ways: pod x/b -> svc {svc.key}:80/tcp, delivered to "
    "pod ")
  assert rep.headline.endswith("; no NetworkPolicy isolates either end")
  rep = ex.explain(explain.resolve(c, ["pod", "x/b"]),
                   explain.resolve(c, ["203.0.113.9:443/tcp"]),
                   reply=False)
  assert rep.headline.startswith(
    "ALLOWED: pod x/b -> 203.0.113.9:443/tcp, leaves the cluster at node")

@pytest.mark.parametrize("zone,hook,node,pod,want", [
  ("pods", "tc_ingress", "n1", "x/a", "sent by x/a"),
  ("pods", "tc_egress", "n1", "x/a", "delivered to x/a"),
  ("pods", "tc_egress", None, None, "delivered to a pod"),
  ("uplink", "tc_ingress", "n1", None, "arriving on n1's uplink"),
  ("uplink", "tc_egress", None, None, "leaving by the node's uplink"),
  ("overlay", "tc_egress", "n2", None, "into the tunnel on n2"),
  ("wg", "tc_ingress", "n2", None, "out of WireGuard on n2"),
  ("lan", "xdp", "n2", None, "lan xdp"),
])
def test_hooks_are_said_from_the_packets_way(zone, hook, node, pod, want):
  assert explain.hook_words(zone, hook, node, pod) == want

def test_a_service_is_judged_on_its_backend_and_answers_from_its_vip():
  case = next(c for c in CASES if c["name"] == "no policy allows everything")
  cluster = cluster_of(case)
  ex = explain.Explainer(cluster, explain.model_views(
    cluster, translate.Config()))
  vip, backend = next(iter(truth.DOC["cluster"]["services"].items()))
  svc = next(s for s in cluster.services.values() if vip in s.cluster_ips)
  rep = ex.explain(explain.resolve(cluster, ["pod", "x/b"]),
                   explain.resolve(cluster, ["svc", f"{svc.key}:80/tcp"]))
  assert rep.verdict == "allowed", explain.format_report(rep)
  first = rep.legs[0].hops[0]
  assert first.translated and backend in first.translated[0]
  back = rep.legs[1].hops[-1]
  assert back.translated and back.translated[0].startswith("src ")
  assert explain._src(rep.legs[1].final) == vip

def _lb_explainer(local=None):
  import test_loadbalancer as lbt  # noqa: PLC0415 - its fixtures
  c = lbt.cluster(lbt.lb_doc(ips=("192.0.2.80",), ext=["198.51.100.1"]))
  views = explain.model_views(c, translate.Config(nodeports=True))
  return c, explain.Explainer(c, views, local=local)

@pytest.mark.parametrize("address", ["192.0.2.80", "198.51.100.1"])
def test_from_outside_to_a_loadbalancer_address_arrives_at_the_node_asked(
    address):
  c, ex = _lb_explainer(local="n2")
  rep = ex.explain(explain.resolve(c, ["203.0.113.7"]),
                   explain.resolve(c, [f"{address}:80/tcp"]))
  assert rep.verdict == "allowed", explain.format_report(rep)
  first = rep.legs[0].hops[0]
  assert (first.node, first.zone, first.hook) == (
    "n2", translate.UPLINK_ZONE, "tc_ingress")
  assert first.translated and first.translated[0].startswith(
    f"dst {address}:80 -> 10.244.")
  # The fixture has endpoints and no pods: the backend is an address.
  assert " for 10.244." in rep.legs[0].detail

def test_without_a_node_asked_a_loadbalancer_address_arrives_at_the_first():
  c, ex = _lb_explainer()
  rep = ex.explain(explain.resolve(c, ["203.0.113.7"]),
                   explain.resolve(c, ["192.0.2.80:80/tcp"]))
  assert rep.legs[0].hops[0].node == "n1"

def test_from_outside_to_an_address_that_is_nobodys_is_still_refused():
  c, ex = _lb_explainer(local="n2")
  with pytest.raises(explain.ExplainError, match="no node to arrive at"):
    ex.explain(explain.resolve(c, ["203.0.113.7"]),
               explain.resolve(c, ["192.0.2.81:80/tcp"]))

# ---------------------------------------------------------------------------
# Planted defects: the comparison goes red
# ---------------------------------------------------------------------------

def test_a_provenance_naming_the_wrong_rule_goes_red(monkeypatch):
  case = next(c for c in CASES if c["name"] == "two policies on one pod "
              "are a union")
  real = explain.Provenance.admitting

  def shifted(self, table, entry):
    return [o.replace("[0]", "[1]") for o in real(self, table, entry)]
  monkeypatch.setattr(explain.Provenance, "admitting", shifted)
  bad = disagreements(case)
  assert bad and all("admitted by" in b for b in bad), bad[:5]

def test_a_provenance_missing_an_isolating_policy_goes_red(monkeypatch):
  case = next(c for c in CASES if c["name"] == "two policies on one pod "
              "are a union")
  real = explain.Provenance.isolating
  monkeypatch.setattr(explain.Provenance, "isolating",
                      lambda self, i, d: real(self, i, d)[:1])
  bad = disagreements(case)
  assert bad and all("isolated by" in b for b in bad), bad[:5]

def test_an_explain_skipping_the_receivers_hook_goes_red(monkeypatch):
  # A path that stops at the sender's veth misses every check the
  # receiver's own hook makes: traffic from outside to an isolated pod.
  case = next(c for c in CASES if c["name"] == "deny all ingress in x")
  real = explain.Explainer._hop

  def no_receiver(self, node, zone, hook, packet, endpoint=None, **kw):
    if zone == "pods" and hook == "tc_egress":
      return None
    return real(self, node, zone, hook, packet, endpoint, **kw)
  monkeypatch.setattr(explain.Explainer, "_hop", no_receiver)
  bad = disagreements(case)
  assert any(b.startswith("ext -> x/") for b in bad), bad[:5]

# ---------------------------------------------------------------------------
# The truth tables, through the BPF objects
# ---------------------------------------------------------------------------

_DROP_RATE = 1_000_000

def _builder_fields(f):
  six = "src_ip6" in f
  out = {"proto": str(f["proto"]).rstrip("6") + ("6" if six else ""),
         "src_ip": f.get("src_ip6") if six else f["src_ip"],
         "dst_ip": f.get("dst_ip6") if six else f["dst_ip"],
         "src_port": f["src_port"], "dst_port": f["dst_port"]}
  if out["proto"].startswith("tcp"):
    out.update(syn=bool(f.get("syn")), ack=bool(f.get("ack")))
  return out

def _output(f):
  six = "src_ip6" in f
  keys = (("src_ip6", "dst_ip6") if six else ("src_ip", "dst_ip"))
  out = {k: str(f[k]) for k in keys}
  out.update(src_port=f["src_port"], dst_port=f["dst_port"])
  return out

def sequences(case, config):
  """{node: PktCase}: every pods-zone hop explain takes on the node, for
  every question of the case, in order, as one sequence on the node's
  compiled policy and tables -- expecting what explain said."""
  cluster = cluster_of(case)
  views = explain.model_views(cluster, config)
  ex = explain.Explainer(cluster, views)
  steps = {n: [] for n in views}
  for i, (label, _os, _od, es, ed, proto, port) in enumerate(
      questions(cluster)):
    rep = ex.explain(es, ed, proto.lower(), port, sport=20000 + i)
    for leg in rep.legs:
      for h in leg.hops:
        if h.zone != config.zone:
          continue
        pod = cluster.pods[h.pod]
        expected = {"bpf_action": h.verdict,
                    "drop_events": [h.record] if h.record else []}
        if h.verdict == "drop":
          rule = h.rule["index"]
          assert h.record and h.record["rule"] == rule, (label, h)
        else:
          expected["output_packet"] = _output(h.out)
        steps[h.node].append(fwl_pkt.PktStep(
          name=f"{label} {leg.name} {h.hook} {h.pod}",
          packet=fwl_pkt.build_packet(_builder_fields(h.inp)),
          expected=expected,
          hook=None if h.hook == "tc_ingress" else h.hook,
          endpoint_ident=views[h.node].pod_idents[h.pod],
          endpoint_addrs=tuple(ipaddress.ip_address(a)
                               for a in (pod.ip, pod.ip6) if a)))
  out = {}
  for node, seq in steps.items():
    if not seq:
      continue
    out[node] = fwl_pkt.PktCase(
      name=f"{case['name']} on {node}", source_fw=views[node].text,
      packet=seq[0].packet, expected={"compiles": True}, state={},
      path=pathlib.Path(f"<explain {node}>"),
      # The uplink's and the tunnel's tables are not the pods' objects'.
      table_data={k: v for k, v in views[node].tables.items()
                  if k not in ("cluster", "cluster6", "nodes", "nodes6")},
      hook="tc_ingress",
      ingress_zone=config.zone,
      endpoint_ident=seq[0].endpoint_ident,
      endpoint_addrs=seq[0].endpoint_addrs, sequence=tuple(seq))
  return out

_BPF_CONFIG = translate.Config(drop_events=_DROP_RATE)

def _compile_cache(monkeypatch, store):
  """clang once per distinct source: the cases share their policy text."""
  real = bpf_runner.compile_c

  def cached(c_source, work_dir=None, cpu=None):
    key = (c_source, cpu)
    if key not in store:
      res = real(c_source, cpu=cpu)
      keep = pathlib.Path(res.obj_path).read_bytes()
      res.cleanup()
      store[key] = keep
    res = real.__globals__["CompileResult"]
    import tempfile  # noqa: PLC0415
    d = pathlib.Path(tempfile.mkdtemp(prefix="fwl-explain-"))
    (d / "fwl_prog.bpf.o").write_bytes(store[key])
    (d / "fwl_prog.bpf.c").write_text(c_source)
    return res(obj_path=d / "fwl_prog.bpf.o",
               source_path=d / "fwl_prog.bpf.c", owned_dir=d)
  monkeypatch.setattr(bpf_runner, "compile_c", cached)

_OBJECTS = {}

@_SKIP_NO_BPF
@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_explain_agrees_with_the_bpf_objects(case, monkeypatch):
  _compile_cache(monkeypatch, _OBJECTS)
  seqs = sequences(case, _BPF_CONFIG)
  assert seqs
  for node, pc in seqs.items():
    result = fwl_runner.run_case(pc)
    got = {o.name: (o.status, o.detail[:600]) for o in result.oracles}
    assert got["bpf"][0] == "pass", (node, got)
    assert result.passed, (node, got)

@_SKIP_NO_BPF
def test_the_bpf_comparison_sees_a_wrong_rule(monkeypatch):
  # explain naming the next rule for a drop: the objects' records say
  # otherwise.
  _compile_cache(monkeypatch, _OBJECTS)
  case = next(c for c in CASES if c["name"] == "deny all ingress in x")
  seqs = sequences(case, _BPF_CONFIG)
  node, pc = next((n, p) for n, p in seqs.items()
                  if any(s.expected["drop_events"] for s in p.sequence))

  def bump(step):
    events = [{**e, "rule": e["rule"] + 1}
              for e in step.expected["drop_events"]]
    return dataclasses.replace(
      step, expected={**step.expected, "drop_events": events})
  bumped = tuple(bump(s) for s in pc.sequence)
  got = {o.name: o.status
         for o in fwl_runner.run_case(dataclasses.replace(
           pc, sequence=bumped)).oracles}
  assert got["bpf"] == "fail", got

@_SKIP_NO_BPF
def test_the_bpf_comparison_sees_a_wrong_verdict(monkeypatch):
  # An explain that called every drop an allow.
  _compile_cache(monkeypatch, _OBJECTS)
  case = next(c for c in CASES if c["name"] == "deny all ingress in x")
  seqs = sequences(case, _BPF_CONFIG)
  node, pc = next((n, p) for n, p in seqs.items()
                  if any(s.expected["bpf_action"] == "drop"
                         for s in p.sequence))
  flipped = tuple(dataclasses.replace(s, expected={
    "bpf_action": "allow", "drop_events": []})
    if s.expected["bpf_action"] == "drop" else s for s in pc.sequence)
  got = {o.name: o.status
         for o in fwl_runner.run_case(dataclasses.replace(
           pc, sequence=flipped)).oracles}
  assert got["bpf"] == "fail", got

# ---------------------------------------------------------------------------
# Names, meanings and the command
# ---------------------------------------------------------------------------

def _cluster():
  case = next(c for c in CASES if c["name"] == "no policy allows everything")
  return cluster_of(case)

@pytest.mark.parametrize("words,want", [
  (["pod", "x/a"], ("pod", "x/a", "10.244.1.10", "n1", None, None)),
  (["x/a:80/tcp"], ("pod", "x/a", "10.244.1.10", "n1", 80, "tcp")),
  (["node", "n2:10250/tcp"], ("node", "n2", "172.18.0.3", "n2", 10250,
                              "tcp")),
  (["10.244.2.10:53/udp"], ("pod", "x/b", "10.244.2.10", "n2", 53, "udp")),
  (["203.0.113.9:443/tcp"], ("ip", "203.0.113.9", "203.0.113.9", None, 443,
                             "tcp")),
  (["[2001:db8::1]:443/tcp"], ("ip", "2001:db8::1", "2001:db8::1", None,
                               443, "tcp")),
])
def test_resolve(words, want):
  e = explain.resolve(_cluster(), words)
  assert (e.kind, e.name, e.address, e.node, e.port, e.proto) == want

def test_plain_why():
  assert explain.plain_why(
    "the receiver's ingress NetworkPolicy: x/a [262] is isolated for "
    "ingress by x/p; admitted by pol_in entry 262/263/tcp/80 from x/p "
    "ingress[0]") == (
    "the receiver's ingress NetworkPolicy: x/a is isolated for ingress by "
    "x/p; admitted by x/p ingress[0]")

def test_a_dns_name_is_resolved_and_said_so():
  seen = []

  def resolver(name, family):
    seen.append((name, family))
    return "93.184.215.14"
  e = explain.resolve(_cluster(), ["example.org:80/tcp"], 4, names=True,
                      resolver=resolver, where="by node n1's resolver")
  assert seen == [("example.org", 4)]
  assert (e.kind, e.name, e.address, e.port) == (
    "ip", "example.org", "93.184.215.14", 80)
  assert e.label() == "example.org"
  assert e.resolved == ("example.org resolved to 93.184.215.14 by node "
                        "n1's resolver; the DNS answer a pod gets may differ")

def test_a_dns_name_that_does_not_resolve_or_sends_is_refused():
  c = _cluster()
  with pytest.raises(explain.ExplainError,
                     match="not a node, a pod .* does not resolve here"):
    explain.resolve(c, ["example.invalid:80/tcp"], names=True,
                    resolver=lambda n, f: None)
  with pytest.raises(explain.ExplainError, match="a packet comes from"):
    explain.resolve(c, ["example.org"])
  # A node's name is the node, dots or not.
  assert explain.resolve(c, ["n1"], names=True,
                         resolver=lambda n, f: "1.2.3.4").kind == "node"

def test_the_cli_says_how_it_resolved_a_name():
  c = _cluster()
  views = explain.model_views(c, translate.Config())
  out = io.StringIO()
  rc = explain.cli(["--from", "pod", "x/a", "--to", "example.org:443/tcp"],
                   out=out, gather_fn=lambda _a: (c, views),
                   resolver=lambda n, f: "203.0.113.9")
  text = out.getvalue()
  assert rc == 0, text
  assert "pod x/a -> example.org:443/tcp" in text.splitlines()[0]
  assert ("(example.org resolved to 203.0.113.9 here; the DNS answer a "
          "pod gets may differ)") in text

def test_resolve_a_service_port_by_name_and_number():
  c = _cluster()
  key = next(iter(sorted(c.services)))
  by_number = explain.resolve(c, ["svc", f"{key}:80/tcp"])
  name = next(p.name for p in c.services[key].ports if p.port == 80)
  by_name = explain.resolve(c, ["svc", f"{key}:{name}"])
  assert by_number.address == by_name.address == c.services[key].cluster_ips[0]
  assert (by_number.port, by_number.proto) == (80, "tcp")

@pytest.mark.parametrize("words,match", [
  (["pod", "x/nope"], "no pod"), (["svc", "x/nope:80/tcp"], "no Service"),
  (["node", "n9"], "no node"), (["pod", "x/a:80/sctp"], "tcp and udp"),
  ([], "say which"),
])
def test_resolve_refuses(words, match):
  with pytest.raises(explain.ExplainError, match=match):
    explain.resolve(_cluster(), words)

@pytest.mark.parametrize("text,kind", [
  ("allow if conntrack(pkt).state in [established, related]", "conntrack"),
  ("drop if pkt.endpoint in iso_eg and not (x)", "egress"),
  ("drop if ident(pkt.dst_ip, ipcache) in iso_in and not (x)",
   "ingress_at_sender"),
  ("drop if pkt.endpoint in iso_in and not (x)", "ingress"),
  (f"allow if ident(pkt.src_ip, ipcache) == {ids.HOST}", "host"),
  ("allow", "admit"), ("redirect to pods", "admit"),
  ("drop if pkt.proto == tcp", "rule"),
])
def test_meaning(text, kind):
  assert explain.meaning(text)[0] == kind

def test_the_explainer_refuses_what_it_does_not_model():
  c = _cluster()
  ex = explain.Explainer(c, explain.model_views(c, translate.Config()))
  key = next(iter(sorted(c.services)))
  with pytest.raises(explain.ExplainError, match="cgroup"):
    ex.explain(explain.resolve(c, ["node", "n1"]),
               explain.resolve(c, ["svc", f"{key}:80/tcp"]))
  with pytest.raises(explain.ExplainError, match="port"):
    ex.explain(explain.resolve(c, ["pod", "x/a"]),
               explain.resolve(c, ["pod", "x/b"]))

def _local_files(tmp_path, cluster, config):
  """A node's running bundle, as the agent and fd leave it."""
  alloc = ids.Allocator()
  plan = translate.translate(cluster, alloc, config)
  state = tmp_path / "agent"
  tables = tmp_path / "tables"
  bundle = tmp_path / "compiled" / "v7"
  for d in (state / "policy", tables, bundle):
    d.mkdir(parents=True)
  (tmp_path / "compiled" / "current").symlink_to(bundle)
  src = state / "policy" / "v7.fw"
  src.write_text(plan.text)
  manifest = {"policy_source": {"path": str(src)}, "tables": {}}
  for name, entries in plan.tables.items():
    path = tables / f"{name}.txt"
    # fd's own spelling: key and value apart, a comment on top.
    path.write_text("# fd\n" + "".join(
      e.replace("=", " ") + "\n" for e in sorted(entries)))
    manifest["tables"][name] = {"source": str(path)}
  (bundle / "manifest.json").write_text(json.dumps(manifest))
  (state / "loaded.json").write_text(json.dumps({"roles": plan.roles}))
  return plan, str(tmp_path / "compiled"), str(state)

def test_the_local_node_is_read_from_its_files(tmp_path):
  c = _cluster()
  config = translate.Config(node_name="n1")
  plan, compiled, state = _local_files(tmp_path, c, config)
  view = explain.read_local_view(config, compiled, state)
  explain._fill_idents(view, c)
  assert view.exact and view.text == plan.text
  assert view.pod_idents == {k: v for k, v in plan.pod_idents.items()
                             if c.pods[k].node == "n1"}
  assert view.tables["iso_in"] == sorted(int(e)
                                         for e in plan.tables["iso_in"])
  # A table entry fd holds and the plan does not: explain reads fd's.
  path = tmp_path / "tables" / "pol_in.txt"
  first = sorted(plan.pod_idents.values())[0]
  path.write_text(path.read_text() + f"{first}/*/any\n")
  again = explain.read_local_view(config, compiled, state)
  assert f"{first}/*/any" in again.tables["pol_in"]

def test_the_local_files_decide_where_they_differ_from_the_model(tmp_path):
  # A pod isolated in the model, admitted by an entry only fd's file
  # has: explain answers with the file, says it is exact, and names the
  # entry as coming from no NetworkPolicy of the snapshot.
  case = next(c for c in CASES if c["name"] == "deny all ingress in x")
  c = cluster_of(case)
  config = translate.Config(node_name="n1")
  plan, compiled, state = _local_files(tmp_path, c, config)
  xa = plan.pod_idents["x/a"]
  path = tmp_path / "tables" / "pol_in.txt"
  path.write_text(path.read_text() + f"{xa}/*/any\n")
  local = explain.read_local_view(config, compiled, state)
  explain._fill_idents(local, c)
  views = explain.model_views(c, translate.Config())
  model = explain.Explainer(c, dict(views))
  views["n1"] = local
  live = explain.Explainer(c, views)
  src = explain.resolve(c, ["pod", "x/c"])
  dst = explain.resolve(c, ["pod", "x/a:80/tcp"])
  assert model.explain(src, dst).verdict == "dropped"
  rep = live.explain(src, dst)
  assert rep.verdict == "allowed"
  hop = rep.legs[0].hops[0]
  assert hop.exact and hop.node == "n1"
  assert any("no NetworkPolicy of this snapshot" in w for w in hop.why)

def test_the_pods_identities_are_as_fd_attached_them(tmp_path):
  # fd's endpoint list, joined to f-cni's records by veth; a veth with
  # no record, or no identity, names nobody.
  (tmp_path / "fabc.json").write_text(json.dumps(
    {"hostInterface": "fabc", "address": "10.244.1.10", "namespace": "x",
     "pod": "a"}))

  class Fd:
    def endpoint_list(self):
      return {"endpoints": [{"endpoint": "fabc", "ident": 4242},
                            {"endpoint": "fzzz", "ident": 7},
                            {"endpoint": "uplink0", "ident": 1}]}
  assert explain._attached_idents(Fd(), str(tmp_path)) == {"x/a": 4242}
  assert explain._attached_idents(None, str(tmp_path)) == {}

def test_cli_text_and_json(tmp_path):
  c = _cluster()
  views = explain.model_views(c, translate.Config())

  def gather(_args):
    return c, views
  out = io.StringIO()
  rc = explain.cli(["--from", "pod", "x/a", "--to", "pod", "y/b:80/tcp"],
                   out=out, gather_fn=gather)
  assert rc == 0 and out.getvalue().startswith("ALLOWED both ways: ")
  assert "what this rests on" not in out.getvalue()
  out = io.StringIO()
  rc = explain.cli(["--from", "pod", "x/a", "--to", "pod", "y/b:80/tcp",
                    "-v"], out=out, gather_fn=gather)
  assert rc == 0 and "verdict: ALLOWED" in out.getvalue()
  assert "what this rests on" in out.getvalue()
  out = io.StringIO()
  rc = explain.cli(["--from", "x/a", "--to", "y/b:80/tcp", "--json"],
                   out=out, gather_fn=gather)
  doc = json.loads(out.getvalue())
  assert rc == 0 and doc["verdict"] == "allowed"
  assert doc["headline"].startswith("ALLOWED") and not doc["depends_on_dns"]
  assert doc["legs"][0]["hops"][0]["where"] == "sent by x/a"
  assert [g["name"] for g in doc["legs"]] == ["forward", "reply"]
  hop = doc["legs"][0]["hops"][0]
  assert {"node", "zone", "hook", "rule", "why", "checks"} <= set(hop)
  assert doc["caveats"] and doc["nodes"]["n1"]["policy_id"].startswith("0x")
  err = io.StringIO()
  rc = explain.cli(["--from", "pod", "x/zz", "--to", "y/b:80/tcp"],
                   out=io.StringIO(), err=err, gather_fn=gather)
  assert rc == 2 and "no pod x/zz" in err.getvalue()

def test_a_name_is_said_to_change_nothing_on_a_cluster_path(tmp_path):
  # LAYER7_REDESIGN.md § 7: `explain --sni`. No endpoints zone holds a
  # connection for f-l7, so on a cluster's path the name decides
  # nothing; the answer says so instead of keeping silent about it.
  c = _cluster()
  views = explain.model_views(c, translate.Config())
  out = io.StringIO()
  rc = explain.cli(["--from", "pod", "x/a", "--to", "pod", "y/b:80/tcp",
                    "--sni", "www.example.org"], out=out,
                   gather_fn=lambda _a: (c, views))
  assert rc == 0
  assert ("name: no policy on these nodes decides a connection by its "
          "name: tls.sni www.example.org changes nothing here") in (
            out.getvalue())
  out = io.StringIO()
  explain.cli(["--from", "x/a", "--to", "y/b:80/tcp", "--host", "a.example"],
              out=out, gather_fn=lambda _a: (c, views))
  assert "http.host a.example changes nothing here" in out.getvalue()
  # Without a name there is nothing to say.
  out = io.StringIO()
  explain.cli(["--from", "x/a", "--to", "y/b:80/tcp"], out=out,
              gather_fn=lambda _a: (c, views))
  assert "name:" not in out.getvalue()
  note = explain.name_note(views, "a.example", "http.host")
  assert note["field"] == "http.host" and note["read_by"] == []

def test_a_node_whose_policy_reads_names_is_named():
  views = {"n1": explain.NodeView(name="n1", config=None, text="allow",
                                  tables={}, pod_idents={}),
           "n2": explain.NodeView(
             name="n2", config=None,
             text='drop if pkt.dst_port == 443 and tls.sni == "a.example"',
             tables={}, pod_idents={})}
  note = explain.name_note(views, "a.example", "tls.sni")
  assert note["read_by"] == ["n2"]
  assert note["text"].startswith("the policy of n2 reads names")

def test_the_agent_dispatches_explain(monkeypatch):
  from f_agent import agent
  seen = {}
  monkeypatch.setattr(explain, "cli", lambda argv: seen.setdefault(
    "argv", argv) and 0)
  agent.main(["explain", "--from", "x/a", "--to", "y/b:80/tcp"])
  assert seen["argv"] == ["--from", "x/a", "--to", "y/b:80/tcp"]

def test_policy_id_matches_the_compilers():
  from fwl import drop_abi
  c = _cluster()
  views = explain.model_views(c, translate.Config())
  ex = explain.Explainer(c, views)
  for n, v in views.items():
    assert ex.state[n].policy_id == drop_abi.policy_id_of(v.text)

def test_the_config_is_the_agents_own(monkeypatch):
  # The command builds the node's translate.Config from the agent's own
  # options and environment, as agent.main does.
  from f_agent import agent
  monkeypatch.setenv("NODE_NAME", "n1")
  args = agent.build_parser().parse_args(["--routing", "tunnel",
                                          "--identities", "cluster"])
  cfg = explain.config_from_args(args)
  assert (cfg.node_name, cfg.routing) == ("n1", "tunnel")
  assert cfg.zone == args.zone
  assert cfg.tunnel and cfg.masquerade == args.masquerade
