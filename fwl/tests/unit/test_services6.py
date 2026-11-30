"""IPv6 Services (`services6 = <table>`): selection, tables, language,
the corpus, and vacuity.

`tests/corpus/38_services6` runs every case through the spec, the
interpreter and BPF_PROG_TEST_RUN. This file holds the IPv6 selection
to golden vectors (the same numbers `tests/test_services.cc` pins
against fd's C++), the table spellings, what the language refuses, that
an IPv4-only policy compiles to exactly what it did before, and plants
defects -- in the interpreter and in the emitted C -- each of which
must turn a corpus case red in the oracle it was planted in.
"""

import ipaddress
import random
from pathlib import Path

import pytest

from fwl import analyzer, ast, emitter, interpreter, parser, pkt
from fwl import runner as fwl_runner
from fwl import service_lb, table_entries
from fwl.errors import FwlException

from .test_services import _SKIP_NO_BPF, _statuses

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "38_services6"
_CASES = sorted(_DIR.glob("*.pkt"))

_TABLES = """\
table services {
  kind = service
  max = 64
  backends = svc_backends
  source = "/var/lib/f/tables/services.txt"
  writable = true
}
table svc_backends {
  kind = backend
  max = 256
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}
table services6 {
  kind = service6
  max = 64
  backends = svc_backends6
  source = "/var/lib/f/tables/services6.txt"
  writable = true
}
table svc_backends6 {
  kind = backend6
  max = 256
  source = "/var/lib/f/tables/svc_backends6.txt"
  writable = true
}
"""

_DUAL = _TABLES + """
endpoints pods { services = services services6 = services6 }
@tc_ingress(pods)
allow
"""


def _ip6(text: str) -> int:
  return int(ipaddress.IPv6Address(text))


def _program(text: str):
  return analyzer.analyze(parser.parse(text))


def _cases(*prefixes: str) -> list[Path]:
  return [p for p in _CASES if p.stem.startswith(prefixes)]


class TestTheSelection:
  """`service_lb`'s IPv6 half: the same chain, four words an address."""

  def test_golden_vectors(self):
    # Pinned in tests/test_services.cc too (Svc6GoldenVectors).
    a = _ip6("fd00:244::20")
    b = _ip6("fd00:96::10")
    assert service_lb.words6(a) == (0xFD000244, 0, 0, 0x20)
    assert service_lb.score6(0, a, 8080) == 0xED8160E5
    assert service_lb.score6(7, a, 8080) == 0xDCFA555D
    assert service_lb.flow_hash6(a, b, 40000, 80, 6, False) == 0x28856A0F
    assert service_lb.flow_hash6(a, b, 40000, 80, 6, True) == 0xA54A5D1A
    table = service_lb.population(
      [service_lb.Backend6(_ip6(f"fd00:244::2{i}"), 8080)
       for i in range(3)], 13)
    assert [str(x) for x in table] == [
      "[fd00:244::20]:8080", "[fd00:244::21]:8080", "[fd00:244::21]:8080",
      "[fd00:244::20]:8080", "[fd00:244::22]:8080", "[fd00:244::22]:8080",
      "[fd00:244::21]:8080", "[fd00:244::20]:8080", "[fd00:244::22]:8080",
      "[fd00:244::21]:8080", "[fd00:244::21]:8080", "[fd00:244::22]:8080",
      "[fd00:244::22]:8080"]

  def test_the_chain_is_the_ipv4_one_with_four_words(self):
    # One definition: the IPv4 score is the one-word case of the chain.
    def chain(slot, words, port):
      h = service_lb.mix32(service_lb.SEED ^ slot)
      for w in words:
        h = service_lb.mix32(h ^ w)
      return service_lb.mix32(h ^ port)
    rng = random.Random(6)
    for _ in range(50):
      ip, port, slot = rng.randrange(2**128), rng.randrange(65536), \
        rng.randrange(1021)
      assert service_lb.score6(slot, ip, port) == chain(
        slot, service_lb.words6(ip), port)
      v4 = rng.randrange(2**32)
      assert service_lb.score(slot, v4, port) == chain(slot, (v4,), port)

  @pytest.mark.parametrize("seed", range(10))
  def test_removing_backend_n_moves_only_ns_flows(self, seed):
    rng = random.Random(seed)
    bs = sorted({service_lb.Backend6(rng.randrange(1, 2**128),
                                     rng.randrange(1, 65536))
                 for _ in range(rng.randrange(2, 8))})
    before = service_lb.population(bs, 251)
    gone = rng.choice(bs)
    after = service_lb.population([b for b in bs if b != gone], 251)
    for old, new in zip(before, after):
      if old != gone:
        assert new == old

  def test_affinity_drops_the_source_port(self):
    a, b = _ip6("fd00:244::10"), _ip6("fd00:96::10")
    assert (service_lb.flow_hash6(a, b, 1, 80, 6, True)
            == service_lb.flow_hash6(a, b, 65535, 80, 6, True))
    assert (service_lb.flow_hash6(a, b, 1, 80, 6, False)
            != service_lb.flow_hash6(a, b, 65535, 80, 6, False))

  def test_the_map_value_fd_writes(self):
    b = service_lb.Backend6(_ip6("fd00::1"), 0x1F90)
    raw = service_lb.lb6_value_bytes([b, b], 3, 1)
    assert len(raw) == 8 + 20 * 3
    assert raw[:8] == (1).to_bytes(4, "little") + bytes(4)
    assert raw[8:24] == ipaddress.IPv6Address("fd00::1").packed
    assert raw[24:26] == b"\x1f\x90" and raw[26:28] == bytes(2)
    assert raw[48:] == bytes(20)


class TestTheTables:
  """`service6` / `backend6` entries: one spelling, one key layout."""

  def test_a_frontend(self):
    e = table_entries.parse("service6", "service",
                            "[fd00:96::10]:53/udp=7+affinity")
    assert e.key == (_ip6("fd00:96::10"), 53, 17)
    assert e.value == 7 | service_lb.AFFINITY_FLAG
    assert table_entries.text("service6", e) == (
      "[fd00:96::10]:53/udp=7+affinity")
    raw = table_entries.key_bytes("service6", e.key)
    assert raw == (ipaddress.IPv6Address("fd00:96::10").packed
                   + b"\x00\x35\x11\x00")

  def test_a_backend(self):
    e = table_entries.parse("backend6", None, "7/[fd00:244::20]:8080")
    assert e.key == (7, _ip6("fd00:244::20"), 8080)
    raw = table_entries.key_bytes("backend6", e.key)
    assert len(raw) == 24
    assert raw[:4] == (7).to_bytes(4, "little")
    assert raw[20:] == b"\x1f\x90\x00\x00"
    assert table_entries.key_text("backend6", e.key) == (
      "7/[fd00:244::20]:8080")

  @pytest.mark.parametrize("kind,text,match", [
    ("service6", "fd00:96::10:80/tcp=7", "IPv6 Service frontend"),
    ("service6", "[10.96.0.10]:80/tcp=7", "not an IPv6 address"),
    ("service6", "[fd00:96::10]:80/sctp=7", "not tcp or udp"),
    ("service", "[fd00:96::10]:80/tcp=7", "not a Service frontend"),
    ("backend6", "7/fd00:244::20:8080", "IPv6 backend"),
    ("backend6", "0/[fd00:244::20]:8080", "names no service"),
    ("backend", "7/[fd00:244::20]:8080", "not a backend"),
  ])
  def test_refusals(self, kind, text, match):
    with pytest.raises(table_entries.EntryError, match=match):
      table_entries.parse(kind, kind.startswith("service") or None, text)

  def test_flows_of_both_families_share_a_dict(self):
    v4 = service_lb.parse_flow("10.0.0.1:1 > 10.96.0.10:80 tcp")
    v6 = service_lb.parse_flow("[::a00:1]:1 > [fd00:96::10]:80 tcp")
    assert not service_lb.is_v6_flow(v4) and service_lb.is_v6_flow(v6)
    assert len({v4, v6}) == 2
    assert service_lb.flow_from_bytes(service_lb.flow_key_bytes(v6)) == v6
    assert len(service_lb.flow_key_bytes(v6)) == 40
    with pytest.raises(ValueError):
      service_lb.parse_flow("10.0.0.1:1 > [fd00:96::10]:80 tcp")


class TestTheLanguage:
  """`services6` on an endpoints zone."""

  def test_both_tables_are_bound_and_read(self):
    program = _program(_DUAL)
    e = program.endpoints[0]
    assert e.services6.resolved == "services6"
    assert e.backends6.resolved == "svc_backends6"
    names = {r.resolved for r in analyzer.table_refs(program)}
    assert {"services6", "svc_backends6"} <= names

  @pytest.mark.parametrize("zone,match", [
    ("endpoints pods { services6 = services6 }", "no services"),
    ("endpoints pods { services = services services6 = services }",
     "kind = service6"),
    ("endpoints pods { services = services6 services6 = services6 }",
     "kind = service$|kind = service;|frontend table, kind = service"),
    ("endpoints pods { services = services services6 = nope }",
     "not a declared table"),
  ])
  def test_refusals(self, zone, match):
    with pytest.raises(FwlException, match=match):
      _program(_TABLES + zone + "\n@tc_ingress(pods)\nallow\n")

  def test_the_maps_are_classified_and_kept_across_a_reload(self):
    program = _program(_DUAL)
    names = emitter.persistent_map_names(program)
    assert emitter.SVC6_FWD_MAP in names and emitter.SVC6_REV_MAP in names
    lb6 = emitter.svc_lb_map(program.endpoints[0].services6.table_id)
    assert lb6 in emitter.service_lb_map_names(program)
    for name in (emitter.SVC6_FWD_MAP, emitter.SVC6_REV_MAP,
                 emitter.SOCK6_FWD_MAP, emitter.SOCK6_REV_MAP):
      kind = emitter._map_kind(name)
      assert kind is not None
      assert kind.lifetime is emitter.MapLifetime.FLOW

  def test_an_ipv4_only_zone_carries_none_of_it(self):
    v4 = _program(_TABLES + "endpoints pods { services = services }\n"
                  "@tc_ingress(pods)\nallow\n")
    files = emitter.emit_bundle(v4)
    text = "".join(files.values())
    assert "svc6" not in text and "fwl_sock6" not in text
    assert emitter.SVC6_FWD_MAP not in emitter.persistent_map_names(v4)

  def test_the_ipv6_translation_follows_the_ipv4_one(self):
    files = emitter.emit_bundle(_program(_DUAL))
    ing = files["pods.tc_ingress.bpf.c"]
    assert ing.index("fwl_svc_xlate(ctx);") < ing.index(
      "fwl_svc6_xlate(ctx);")
    egr = files["pods.tc_egress.bpf.c"]
    assert "return fwl_svc_out46(ctx);" in egr
    assert "return fwl_svc_out(ctx);" not in egr.split(
      "fwl_svc_out46(struct")[1]

  def test_the_manifest_names_the_ipv6_frontend_table(self):
    from fwl import cli
    program = _program(_DUAL)
    rows = cli._manifest_tables(program)["tables"]
    assert rows["services6"]["kind"] == "service6"
    assert rows["services6"]["backends"] == "svc_backends6"
    assert rows["services6"]["lb_map"].startswith("fwl_svclb_")


# --- the corpus, and what makes it not vacuous -------------------------


_TRANSLATING = _cases("pass_selection6_", "pass_udp6_frontend_translates",
                      "pass_clusterip6", "pass_declared_slots",
                      "pass_affinity6_")
_REVERSING = _cases("pass_reply6_is_translated", "pass_implied_egress",
                    "pass_tier2_egress", "pass_udp6_reply")
_JUDGED = _cases("pass_policy_admits")
_HAIRPIN = _cases("pass_hairpin6_")
_REFUSED = _cases("pass_frontend6_with_no", "pass_udp6_frontend_with_no")


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 40
    assert len(_TRANSLATING) >= 8
    assert len(_REVERSING) >= 4
    assert len(_cases("seq_")) >= 4
    assert len(_cases("fail_")) >= 6
    assert len(_cases("pass_nodeport6_")) >= 5

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _TRANSLATING + _JUDGED + _HAIRPIN
                           + _REFUSED, ids=lambda p: p.stem)
  def test_an_interpreter_that_translates_nothing_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(
      interpreter, "translate_service6",
      lambda packet, *a: interpreter.ServiceOutcome(packet=packet))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _REVERSING, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_reverses_ipv6_goes_red(
      self, monkeypatch, path):
    real = interpreter.reverse_service

    def v4_only(packet, state):
      if packet.get("ether_type") == 0x86DD:
        return None
      return real(packet, state)
    monkeypatch.setattr(interpreter, "reverse_service", v4_only)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  def test_an_interpreter_judging_the_clusterip_goes_red(self, monkeypatch):
    real = interpreter.translate_service6

    def late(packet, *a):
      out = real(packet, *a)
      out.packet = packet
      return out
    monkeypatch.setattr(interpreter, "translate_service6", late)
    for path in _JUDGED:
      statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
      assert statuses["interpreter"] == "fail", (path.stem, statuses)

  def test_an_ipv6_selection_ignoring_the_source_port_goes_red(
      self, monkeypatch):
    real = service_lb.flow_hash6
    monkeypatch.setattr(
      service_lb, "flow_hash6",
      lambda s, d, sp, dp, p, a: real(s, d, 0, dp, p, a))
    red = [p for p in _cases("pass_selection6_")
           if _statuses(fwl_runner.run_case(pkt.load(p)))[
             "interpreter"] == "fail"]
    assert len(red) >= 2

  # The emitted program.

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _TRANSLATING + _JUDGED + _REFUSED,
                           ids=lambda p: p.stem)
  def test_an_object_without_the_translation_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(emitter, "SVC6_XLATE_CALL", "")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _REVERSING, ids=lambda p: p.stem)
  def test_an_object_that_never_reverses_goes_red(self, monkeypatch, path):
    # Both families' reverse routed through the IPv4 one alone.
    monkeypatch.setattr(emitter, "_route_through_svc_out46",
                        emitter._route_through_svc_out)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,cut,paste", [
    # The source port left out of the flow hash.
    ("pass_selection6_hashes_the_flow_to_backend_21",
     "__u32 sport = affinity ? 0 : bpf_ntohs(f->sport);",
     "__u32 sport = 0;"),
    # Affinity ignored.
    ("pass_affinity6_ignores_source_port_40001",
     "__u32 sport = affinity ? 0 : bpf_ntohs(f->sport);",
     "__u32 sport = bpf_ntohs(f->sport);"),
    # One word of the source address left out of the hash.
    ("pass_selection6_hashes_the_flow_to_backend_21",
     "  h = fwl_svc_mix(h ^ bpf_ntohl(f->saddr[3]));\n", ""),
    # A remembered backend used without asking whether it is live.
    ("pass_flow6_whose_backend_left_is_reselected",
     "      fwl_svc6_alive(number, fw->ip, fw->port)) {",
     "      1) {"),
    # A remembered backend never used.
    ("pass_flow6_keeps_the_backend_it_was_given",
     "  if (fw && fw->number == number &&", "  if (0 &&"),
    # The service number not checked against the remembered one.
    ("pass_remembered_backend6_of_another_service_is_ignored",
     "  if (fw && fw->number == number &&",
     "  if (fw && (number = fw->number, 1) &&"),
    # No backend reads as "leave it alone".
    ("pass_frontend6_with_no_backend_refuses_with_icmp6",
     "  if (bpf_skb_load_bytes(ctx, FWL_SVC6_IP_OFF, buf + 48, 48))\n"
     "    return XDP_DROP;",
     "  return FWL_CONTINUE;"),
    # The refusal sent as another ICMPv6 type.
    ("pass_udp6_frontend_with_no_backend_refuses_with_icmp6",
     "  buf[40] = 1;\n  buf[41] = 4;", "  buf[40] = 1;\n  buf[41] = 1;"),
    # The refusal's checksum without its pseudo-header.
    ("pass_frontend6_with_no_backend_refuses_with_icmp6",
     "  s = bpf_csum_diff(0, 0, tail, sizeof(tail), (__u32)s);\n",
     "  s = 0;\n"),
    # The refusal carrying the wrong bytes of the packet.
    ("pass_frontend6_with_no_backend_refuses_with_icmp6",
     "buf + 48, 48))\n    return XDP_DROP;",
     "buf + 48, 48))\n    return XDP_DROP;\n  buf[48 + 9] ^= 1;"),
    # The hairpin's source left as the pod's own address.
    ("pass_hairpin6_hands_the_packet_back_from_the_service",
     "    if (fwl_svc6_rewrite(ctx, proto, FWL_SVC6_SADDR, f.saddr, "
     "f.daddr,",
     "    if (fwl_svc6_rewrite(ctx, proto, FWL_SVC6_SADDR, f.saddr, "
     "f.saddr,"),
    # The hairpin reply's port left as the backend's.
    ("pass_hairpin6_reply_returns_from_the_frontend",
     "                         FWL_SVC6_SPORT, f.sport, vport) ||",
     "                         FWL_SVC6_SPORT, f.sport, f.sport) ||"),
    # The L4 checksum left alone for an address change: caught only by
    # the oracle's recomputation over the IPv6 pseudo-header.
    ("pass_clusterip6_translates_to_its_backend",
     "    if (bpf_l4_csum_replace(ctx, csum_off, 0, (__u32)diff,\n"
     "                            mangled | BPF_F_PSEUDO_HDR))\n"
     "      return -1;\n", ""),
    # The reply translated back with the frontend's port only.
    ("pass_reply6_is_translated_back_to_the_frontend",
     "  fwl_svc6_cpy(addr, rv->addr);", "  fwl_svc6_cpy(addr, f.saddr);"),
  ])
  def test_a_broken_translation_fails_on_bpf(self, monkeypatch, stem, cut,
                                             paste):
    which = next(n for n in ("_SVC6_SELECT_TEMPLATE",
                             "_SVC6_HELPERS_TEMPLATE",
                             "_SVC6_XLATE_TEMPLATE", "_SVC6_OUT_TEMPLATE")
                 if cut.replace("{", "{{").replace("}", "}}")
                 in getattr(emitter, n))
    text = getattr(emitter, which)
    cut_t = cut.replace("{", "{{").replace("}", "}}")
    paste_t = paste.replace("{", "{{").replace("}", "}}")
    assert text.count(cut_t) == 1, (which, cut_t)
    monkeypatch.setattr(emitter, which, text.replace(cut_t, paste_t))
    if which == "_SVC6_SELECT_TEMPLATE":
      # The helpers template was built from the selection's text.
      monkeypatch.setattr(
        emitter, "_SVC6_HELPERS_TEMPLATE",
        emitter._SVC6_HELPERS_TEMPLATE.replace(cut_t, paste_t))
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  def test_an_interpreter_sending_ipv6_nodeports_on_goes_red(
      self, monkeypatch):
    # The no-IPv6-source-NAT guard dropped from the model: a NodePort
    # flow to another node's backend would be translated and leave.
    real = interpreter.translate_service6

    def unguarded(packet, decl, *a):
      class D:
        def __getattr__(self, name):
          return False if name == "snat_remote" else getattr(decl, name)
      out = real(packet, D(), *a)
      return out
    monkeypatch.setattr(interpreter, "translate_service6", unguarded)
    path = _DIR / "pass_nodeport6_to_a_remote_backend_is_dropped.pkt"
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_an_object_without_the_remote_guard_goes_red(self, monkeypatch):
    monkeypatch.setattr(emitter, "SVC6_REMOTE_GUARD", "")
    path = _DIR / "pass_nodeport6_to_a_remote_backend_is_dropped.pkt"
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_a_guard_that_reads_the_wrong_address_goes_red(self, monkeypatch):
    # The guard asking about the client instead of the backend: the
    # node's own NodePort backend reads as remote.
    monkeypatch.setattr(emitter, "SVC6_REMOTE_GUARD",
                        emitter.SVC6_REMOTE_GUARD.replace(
                          "k6.addr, be.ip, 16", "k6.addr, f.saddr, 16"))
    path = _DIR / "pass_nodeport6_to_the_nodes_own_address_is_local.pkt"
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_a_selection_map_from_the_ipv4_definition_goes_red(
      self, monkeypatch):
    # The BPF oracle's seed of fd's derived IPv6 map, filled by the IPv4
    # score of the address's low word: the program then selects backends
    # the interpreter, reading the IPv6 definition, does not.
    real_init = fwl_runner._service_lb_init

    def wrong(program, tables):
      real = service_lb.score6
      service_lb.score6 = lambda s, ip, p: service_lb.score(
        s, ip & 0xFFFFFFFF, p)
      try:
        return real_init(program, tables)
      finally:
        service_lb.score6 = real
    monkeypatch.setattr(fwl_runner, "_service_lb_init", wrong)
    red = 0
    for path in _cases("pass_selection6_"):
      statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
      red += statuses["bpf"] == "fail"
    assert red >= 1


def test_ast_kinds() -> None:
  """The IPv6 kinds are table kinds, Services kinds and frontends."""
  assert {"service6", "backend6"} <= set(ast.TABLE_KINDS)
  assert {"service6", "backend6"} <= ast.TABLE_SERVICE_KINDS
  assert ast.TABLE_FRONTEND_KINDS["service6"] == "backend6"
