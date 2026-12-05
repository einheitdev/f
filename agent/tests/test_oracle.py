"""IV-A6: the truth tables, the reference against them, and the
translation against the reference through fwl's interpreter."""

import copy
import dataclasses
import fnmatch
import pathlib

import pytest
import yaml

from fwl import analyzer, ast, interpreter, parser, pkt

from f_agent import identity as ids
from f_agent import oracle
from f_agent import translate

CORPUS = pathlib.Path(__file__).parent / "corpus" / "netpol_truth.yaml"
DOC = yaml.safe_load(CORPUS.read_text())
FWL = type("Fwl", (), {"analyzer": analyzer, "ast": ast,
                       "interpreter": interpreter, "parser": parser,
                       "pkt": pkt})
PROBES = [("TCP", 80), ("TCP", 81), ("UDP", 80), ("UDP", 81)]

def case_doc(case):
  """The base cluster with the case's pod overrides and policies."""
  cluster = copy.deepcopy(DOC["cluster"])
  for key, pod in cluster["pods"].items():
    pod.setdefault("ports", copy.deepcopy(cluster["ports"]))
    pod.update(copy.deepcopy((case.get("pods") or {}).get(key, {})))
  return {"cluster": cluster, "policies": case.get("policies") or []}

def ends_of(cluster):
  """Every pod, the outside address and each node's own address."""
  ends = [oracle.End(pod=k) for k in sorted(cluster.pods)]
  ends.append(oracle.End(ip=DOC["cluster"]["others"]["ext"]))
  for name, n in sorted(cluster.nodes.items()):
    ends.append(oracle.End(ip=n.internal_ips[0], node=name))
  return ends

def name_of(end):
  if end.pod:
    return end.pod
  return f"node:{end.node}" if end.node else "ext"

def expected(rules, cluster, src, dst):
  """The verdict a case's ordered [verdict, "src -> dst"] rules give."""
  verdict = None
  for v, pattern in rules:
    s, d = (x.strip() for x in pattern.split("->"))
    if s == "host":
      ok_s = (src.node is not None and dst.pod is not None
              and cluster.pods[dst.pod].node == src.node)
    else:
      ok_s = fnmatch.fnmatchcase(name_of(src), s)
    if ok_s and fnmatch.fnmatchcase(name_of(dst), d):
      verdict = v == "allow"
  assert verdict is not None, f"no rule covers {name_of(src)} -> " \
                              f"{name_of(dst)}"
  return verdict

CASES = DOC["cases"]

@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_reference_reproduces_the_truth_table(case):
  cluster = oracle.cluster_from_doc(case_doc(case))
  ref = oracle.Reference(cluster)
  ends = ends_of(cluster)
  wrong = []
  for probe, rules in case["expect"].items():
    proto, port = probe.split("/")
    for s in ends:
      for d in ends:
        if s == d or (s.pod is None and d.pod is None):
          continue
        want = expected(rules, cluster, s, d)
        got = ref.allowed(s, d, proto, int(port))
        if got != want:
          wrong.append(f"{probe} {name_of(s)} -> {name_of(d)}: "
                       f"table {want}, reference {got}")
  assert not wrong, "\n".join(wrong)

@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_datapath_agrees_with_the_reference(case):
  cluster = oracle.cluster_from_doc(case_doc(case))
  bad = oracle.check(cluster, FWL, ends_of(cluster), PROBES,
                     services=services_of())
  assert not bad, "\n".join(bad[:40])

def services_of():
  """(ClusterIP, backend End) for the corpus's Services."""
  return [(vip, oracle.End(pod=pod))
          for vip, pod in DOC["cluster"]["services"].items()]

def test_the_oracle_catches_egress_judged_on_the_clusterip():
  """Vacuity: policy judged before the translation is a hole.

  With f translating Services at the sender's veth, the sender's egress
  policy and the destination's ingress policy are judged on the backend.
  Hand the rules the packet as the client addressed it -- what judging
  before the DNAT means -- and x/*, whose egress allows only `y`, is
  refused the Service whose backend is in `y`: the rules see the
  ClusterIP, which is no pod of `y`.
  """
  case = next(c for c in CASES if c["name"] == "x egress only to y on "
              "tcp/80")
  cluster = oracle.cluster_from_doc(case_doc(case))
  real = interpreter.translate_service

  def late(packet, *a):
    out = real(packet, *a)
    out.packet = packet
    return out
  interpreter.translate_service = late
  try:
    bad = oracle.check(cluster, FWL, ends_of(cluster), [("TCP", 80)],
                       services=services_of())
  finally:
    interpreter.translate_service = real
  assert any(b.startswith("x/") and "10.96.0.11" in b
             and "datapath False" in b for b in bad), bad
  assert all("10.96.0." in b for b in bad), bad

def test_the_oracle_catches_a_service_left_untranslated():
  """Vacuity: a datapath that leaves the ClusterIP alone goes red."""
  case = next(c for c in CASES if c["name"] == "no policy allows everything")
  cluster = oracle.cluster_from_doc(case_doc(case))
  real = interpreter.translate_service
  interpreter.translate_service = (
    lambda packet, *a: interpreter.ServiceOutcome(packet=packet))
  try:
    bad = oracle.check(cluster, FWL, ends_of(cluster), [("TCP", 80)],
                       services=services_of())
  finally:
    interpreter.translate_service = real
  assert bad and all("10.96.0." in b for b in bad), bad

def test_the_oracle_catches_a_reply_not_translated_back():
  """Vacuity: a reply reaching the client from the backend's address."""
  case = next(c for c in CASES if c["name"] == "no policy allows everything")
  cluster = oracle.cluster_from_doc(case_doc(case))
  real = interpreter.reverse_service
  interpreter.reverse_service = lambda *a: None
  try:
    bad = oracle.check(cluster, FWL, ends_of(cluster), [("UDP", 81)],
                       services=services_of())
  finally:
    interpreter.reverse_service = real
  assert bad and all("reply was dropped" in b for b in bad), bad

def _without_sender_side_check(monkeypatch):
  real = translate._drop_unless

  def without(guard, site, families=(4,), blocks=(), **kw):
    if site == "ingress_at_sender":
      return []
    return real(guard, site, families, blocks, **kw)
  monkeypatch.setattr(translate, "_drop_unless", without)

def _conntrack_blind_to_delivery(monkeypatch):
  """Every hook reads the node's conntrack alike, as through 0.11."""
  real = interpreter.ConntrackTable.state_for
  monkeypatch.setattr(
    interpreter.ConntrackTable, "state_for",
    lambda self, packet, v6=False, hook=None, mark=False:
      real(self, packet, v6, mark=mark))

def test_the_oracle_catches_a_missing_sender_side_check(monkeypatch):
  """Vacuity: drop the sender-side ingress check from a datapath whose
  @tc_egress reads a flow the sender's hook opened as established (as
  through 0.11), and the oracle sees it.

  The conntrack entry the sender's hook creates for the very first
  packet then makes that packet `established` at a receiver on the same
  node, whatever the receiver's policy: every same-node pod reaches
  y/b, and only the pods of the other node are refused.
  """
  case = next(c for c in CASES if "destination refuses" in c["name"])
  cluster = oracle.cluster_from_doc(case_doc(case))
  _without_sender_side_check(monkeypatch)
  _conntrack_blind_to_delivery(monkeypatch)
  bad = oracle.check(cluster, FWL, ends_of(cluster), [("TCP", 80)])
  same_node = {"x/a", "x/c", "z/a", "z/c"}
  assert {b.split(" ")[0] for b in bad} == same_node, bad
  assert all("-> y/b" in b and "datapath True" in b for b in bad), bad

def test_the_receiver_judges_a_same_node_sender_on_its_own(monkeypatch):
  """Without the sender-side check, the receiver's @tc_egress refuses
  the same-node pods by itself: the flow their hook opened is new to it
  until it admits it (FWL_V04_SPEC.md, Conntrack, "Delivery"). The
  sender-side check is a second line, no longer the only one."""
  case = next(c for c in CASES if "destination refuses" in c["name"])
  cluster = oracle.cluster_from_doc(case_doc(case))
  _without_sender_side_check(monkeypatch)
  assert oracle.check(cluster, FWL, ends_of(cluster), [("TCP", 80)]) == []

def test_the_oracle_catches_an_except_ignored():
  """Vacuity: a block selector that ignores its excepts goes red."""
  case = next(c for c in CASES if c["name"] == "ipBlock with an except, "
              "ingress")
  cluster = oracle.cluster_from_doc(case_doc(case))
  real = translate.BlockSel.contains

  def ignoring(self, prefix):
    return real(dataclasses.replace(self, excepts=()), prefix)
  translate.BlockSel.contains = ignoring
  try:
    bad = oracle.check(cluster, FWL, ends_of(cluster), [("TCP", 80)])
  finally:
    translate.BlockSel.contains = real
  assert any("10.244.2" in b or "x/b -> x/a" in b or "y/a -> x/a" in b
             for b in bad), bad

def test_the_oracle_catches_a_selector_without_its_namespace():
  """Vacuity: a podSelector peer that forgets its namespace goes red."""
  case = next(c for c in CASES if c["name"] == "two peers are OR")
  cluster = oracle.cluster_from_doc(case_doc(case))
  real = translate.PodSel.matches
  real_candidates = translate.candidates

  def loose(self, key):
    return real(dataclasses.replace(self, namespace=None), key)

  # The namespace is held in two places: the match, and the index that
  # offers a namespaced selector only its own namespace's identities.
  def everything(_sel, universe, _index):
    return universe.items()
  translate.PodSel.matches = loose
  translate.candidates = everything
  try:
    bad = oracle.check(cluster, FWL, ends_of(cluster), [("TCP", 80)])
  finally:
    translate.PodSel.matches = real
    translate.candidates = real_candidates
  assert bad

def test_a_pod_cannot_claim_another_pods_address():
  """Per-endpoint anti-spoofing, through the generated policy.

  A pod peer is judged by the sender's endpoint identity at its own
  hook, but an ipBlock peer can only be judged by address: in "ipBlock
  with an except, ingress" x/a admits 10.244.0.0/16 except node n2's
  /24, and x/b (on n2) that sent as x/c would match the block. The
  sender's @tc_ingress source check drops the forgery first, for every
  pod outside the block.
  """
  case = next(c for c in CASES if c["name"] == "ipBlock with an except, "
              "ingress")
  cluster = oracle.cluster_from_doc(case_doc(case))
  dp = oracle.Datapath(cluster, FWL)
  inside = cluster.pods["x/c"].ip
  for src in ("x/b", "y/a", "y/c", "z/b"):
    dp.reset()
    assert not dp.forged(oracle.End(pod=src), oracle.End(pod="x/a"),
                         "TCP", 80, inside), src
  # And the real x/c still reaches it.
  dp.reset()
  assert dp.send(oracle.End(pod="x/c"), oracle.End(pod="x/a"), "TCP",
                 40000, 80)

def test_without_the_source_check_a_forgery_gets_through():
  """Vacuity: with the check gone, the same forgery is admitted."""
  case = next(c for c in CASES if c["name"] == "ipBlock with an except, "
              "ingress")
  cluster = oracle.cluster_from_doc(case_doc(case))
  dp = oracle.Datapath(cluster, FWL)
  real = interpreter.check_endpoint_source
  interpreter.check_endpoint_source = lambda packet, addrs: None
  try:
    assert dp.forged(oracle.End(pod="x/b"), oracle.End(pod="x/a"), "TCP",
                     80, cluster.pods["x/c"].ip)
  finally:
    interpreter.check_endpoint_source = real

TUNNEL = translate.Config(routing="tunnel")

@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_datapath_agrees_with_the_reference_through_the_tunnel(case):
  """With encapsulation, a pod on another node is judged by the
  receiver as the identity its node carried, not by address."""
  cluster = oracle.cluster_from_doc(case_doc(case))
  bad = oracle.check(cluster, FWL, ends_of(cluster), PROBES,
                     config=TUNNEL, services=services_of())
  assert not bad, "\n".join(bad[:40])

def _per_node_numbering(cluster):
  """Each node numbers label sets from its own base: what per-node
  allocation was."""
  out = {}
  for k, name in enumerate(sorted(cluster.nodes)):
    a = ids.Allocator()
    a._next["pod"] = ids.FIRST_POD + 1000 * k
    out[name] = a
  return out

def test_the_oracle_catches_identities_numbered_per_node_with_a_tunnel():
  """Vacuity: a carried identity must mean the same on every node.

  Number each node's label sets from its own base and the receiver
  reads the sender's number as some other label set, or none: the
  cross-node verdicts go wrong. Natively the same numbering is
  harmless, because nothing carries a number between nodes -- which is
  also the proof that the tunnel's datapath reads the carried identity
  and not the receiver's ipcache.
  """
  case = next(c for c in CASES if c["name"] == "matchExpressions In, from "
              "any namespace")
  cluster = oracle.cluster_from_doc(case_doc(case))
  bad = oracle.check(cluster, FWL, ends_of(cluster), [("TCP", 80)],
                     config=TUNNEL,
                     allocators=_per_node_numbering(cluster))
  assert bad, "per-node numbering went unnoticed through the tunnel"
  native = oracle.check(cluster, FWL, ends_of(cluster), [("TCP", 80)],
                        allocators=_per_node_numbering(cluster))
  assert not native, native

def test_the_oracle_catches_a_receiver_that_ignores_the_carried_identity():
  """Vacuity: the receiver's tunnel read is what makes the numbering
  matter. With it reading the ipcache instead, per-node numbering in
  tunnel mode goes unnoticed again."""
  case = next(c for c in CASES if c["name"] == "matchExpressions In, from "
              "any namespace")
  cluster = oracle.cluster_from_doc(case_doc(case))
  real = translate._SITES["ingress_tunnel"]
  translate._SITES["ingress_tunnel"] = translate._SITES["ingress"]
  try:
    bad = oracle.check(cluster, FWL, ends_of(cluster), [("TCP", 80)],
                       config=TUNNEL,
                       allocators=_per_node_numbering(cluster))
  finally:
    translate._SITES["ingress_tunnel"] = real
  assert not bad, bad
