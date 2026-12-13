"""Origins (`origins = <table>` on a frontend table): the tables, the
language, byte-identity without them, and vacuity.

`tests/corpus/40_origins` runs every case through the spec, the
interpreter and BPF_PROG_TEST_RUN. A frontend whose value carries
`+origins` is translated only for a source some prefix of its number
covers, and to the backends of the number the longest prefix gives:
LoadBalancer source ranges, and `externalTrafficPolicy: Local`'s split
between the cluster's own sources and the wire's. This file holds the
entry spellings and key layout (the same bytes `tests/test_tables.cc`
pins against fd's C++), what the language refuses, that a policy
naming no origins compiles to exactly what it did before, and plants
defects -- in the interpreter and in the emitted C -- each of which
must turn a corpus case red in the oracle it was planted in.
"""

import ipaddress
from pathlib import Path

import pytest

from fwl import analyzer, ast, cli, emitter, interpreter, parser, pkt
from fwl import runner as fwl_runner
from fwl import service_lb, table_entries
from fwl.errors import FwlException

from .test_services import _SKIP_NO_BPF, _statuses

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "40_origins"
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
"""

_PLAIN = _TABLES + """
endpoints pods { services = services }
@tc_ingress(pods)
allow
"""

_WITH = _TABLES.replace(
  "  backends = svc_backends\n",
  "  backends = svc_backends\n  origins = svc_origins\n") + """
table svc_origins {
  kind = origin
  max = 512
  source = "/var/lib/f/tables/svc_origins.txt"
  writable = true
}

endpoints pods { services = services }
@tc_ingress(pods)
allow
"""


def _program(text: str):
  return analyzer.analyze(parser.parse(text))


def _cases(*names: str) -> list[Path]:
  return [p for p in _CASES if p.stem.startswith(names)]


# Every case where an origin decides: a source refused, or sent to the
# number its prefix gives rather than the frontend's own.
_FILTERED = _cases("pass_a_source_out_of_range", "pass_an_empty_origin",
                   "pass_another_numbers_origin",
                   "pass_lb_from_outside_out_of_range",
                   "pass_v6_source_out_of_range",
                   "pass_v4_origins_do_not_classify_v6")
_MAPPED = _cases("pass_an_origin_names_the_number",
                 "pass_the_longest_origin_prefix",
                 "pass_local_lb_from_outside",
                 "pass_v6_the_longest_origin_prefix",
                 "pass_v6_local_lb_from_outside")


class TestTheTables:
  """`origin` / `origin6` entries, and the `+origins` flag."""

  def test_an_origin(self):
    e = table_entries.parse("origin", "number", "7/203.0.113.9/24=9")
    assert e.key == (7, ipaddress.IPv4Network("203.0.113.0/24"))
    assert e.value == 9
    assert table_entries.text("origin", e) == "7/203.0.113.0/24=9"
    # Pinned in tests/test_tables.cc (OriginKeyLayout).
    assert table_entries.key_bytes("origin", e.key) == (
      (56).to_bytes(4, "little") + (7).to_bytes(4, "little")
      + bytes([203, 0, 113, 0]))

  def test_a_bare_address_is_one_host(self):
    e = table_entries.parse("origin", "number", "7/10.0.0.1=7")
    assert e.key[1].prefixlen == 32
    assert table_entries.key_text("origin", e.key) == "7/10.0.0.1/32"

  def test_an_origin6(self):
    e = table_entries.parse("origin6", "number", "12/fd00:244::/56=13")
    raw = table_entries.key_bytes("origin6", e.key)
    assert len(raw) == 24
    assert raw[:8] == (32 + 56).to_bytes(4, "little") + (12).to_bytes(
      4, "little")
    assert raw[8:] == ipaddress.IPv6Address("fd00:244::").packed
    assert table_entries.text("origin6", e) == "12/fd00:244::/56=13"

  def test_the_longest_prefix_of_the_number_wins(self):
    es = [table_entries.parse("origin", "number", t) for t in (
      "7/0.0.0.0/0=8", "7/10.244.0.0/16=7", "9/10.244.0.0/24=9")]
    addr = int(ipaddress.IPv4Address("10.244.0.5"))
    assert table_entries.lookup("origin", es, (7, addr)).value == 7
    assert table_entries.lookup("origin", es, (7, 1)).value == 8
    assert table_entries.lookup("origin", es, (5, addr)) is None

  @pytest.mark.parametrize("text,canonical", [
    ("7+origins", "7+origins"),
    ("7+origins+affinity", "7+affinity+origins"),
    ("7+affinity", "7+affinity"),
  ])
  def test_the_frontend_flags(self, text, canonical):
    v = table_entries.parse_service_value(text)
    assert v & service_lb.NUMBER_MAX == 7
    assert bool(v & service_lb.ORIGINS_FLAG) == ("origins" in text)
    assert table_entries.service_value_text(v) == canonical

  @pytest.mark.parametrize("kind,text,match", [
    ("origin", "7/10.0.0.0/8", "no service number"),
    ("origin", "0/10.0.0.0/8=7", "names no service"),
    ("origin", "7/10.0.0.0/8=0", "names no service"),
    ("origin", "7/fd00::/8=7", "holds IPv4"),
    ("origin6", "7/10.0.0.0/8=7", "holds IPv6"),
    ("origin", "10.0.0.0/8=7", "not an origin"),
    ("service", "10.96.0.10:80/tcp=7+origins+origins", "not a service"),
    ("service", "10.96.0.10:80/tcp=7+local", "not a service"),
  ])
  def test_refusals(self, kind, text, match):
    with pytest.raises(table_entries.EntryError, match=match):
      table_entries.parse(kind, "number", text)


class TestTheLanguage:
  """`origins = <table>` on a frontend table."""

  def test_the_table_is_bound_and_read(self):
    program = _program(_WITH)
    e = program.endpoints[0]
    assert e.origins.resolved == "svc_origins"
    assert e.origins6 is None
    names = {r.resolved for r in analyzer.table_refs(program)}
    assert "svc_origins" in names

  def test_the_manifest_has_the_table(self):
    rows = cli._manifest_tables(_program(_WITH))["tables"]
    row = rows["svc_origins"]
    assert row["kind"] == "origin" and row["value"] == "number"
    assert row["referenced"] and row["writable"]

  def test_no_origins_emits_what_it_always_did(self):
    text = "\n".join(emitter.emit_bundle(_program(_PLAIN)).values())
    assert "FWL_SVC_ORIGINS" not in text and "origin_key" not in text
    # The tally has every slot in every bundle, `filtered` never counted
    # here: fd names the slots by position, and `moved` and `clash`
    # follow it (FWL_V04_SPEC.md § Services, "Stats").
    assert "#define FWL_SVC_STAT_SLOTS      9\n" in text
    assert "fwl_svc_stat(FWL_SVC_STAT_FILTERED)" not in text

  def test_origins_emit_the_trie_the_check_and_the_slot(self):
    files = emitter.emit_bundle(_program(_WITH))
    ingress = next(t for n, t in files.items()
                   if n.endswith(".c") and "fwl_svc_xlate(" in t
                   and "static __always_inline int fwl_svc_xlate" in t)
    assert "BPF_MAP_TYPE_LPM_TRIE" in ingress
    assert "if (*sv & FWL_SVC_ORIGINS)" in ingress
    assert "#define FWL_SVC_STAT_FILTERED   6" in ingress
    assert "fwl_svc_stat(FWL_SVC_STAT_FILTERED)" in ingress
    assert "#define FWL_SVC_STAT_SLOTS      9" in ingress
    # Every object declaring the shared tally declares the same size.
    for name, t in files.items():
      if "fwl_svc_stats SEC" in t:
        assert "#define FWL_SVC_STAT_SLOTS      9" in t, name

  def test_an_origin_table_is_named_by_kind(self):
    assert ast.TABLE_ORIGIN_KINDS == {"service": "origin",
                                      "service6": "origin6"}
    assert {"origin", "origin6"} <= ast.TABLE_SERVICE_KINDS

  def test_an_origin_table_cannot_be_read_by_a_rule(self):
    with pytest.raises(FwlException, match="kind = origin"):
      _program(_WITH.replace(
        "@tc_ingress(pods)\nallow",
        "@tc_ingress(pods)\ndrop if pkt.src_ip in svc_origins\nallow"))


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 25
    assert len(_FILTERED) >= 5
    assert len(_MAPPED) >= 4
    assert len(_cases("seq_")) >= 2
    assert len(_cases("fail_")) >= 6

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _FILTERED + _MAPPED,
                           ids=lambda p: p.stem)
  def test_an_interpreter_ignoring_origins_goes_red(self, monkeypatch,
                                                    path):
    monkeypatch.setattr(interpreter, "_svc_origin",
                        lambda td, ref, front, number, src: number)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _MAPPED, ids=lambda p: p.stem)
  def test_an_interpreter_keeping_the_frontends_number_goes_red(
      self, monkeypatch, path):
    real = interpreter._svc_origin

    def admit_only(td, ref, front, number, src):
      return None if real(td, ref, front, number, src) is None else number
    monkeypatch.setattr(interpreter, "_svc_origin", admit_only)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  def test_an_interpreter_taking_the_shortest_prefix_goes_red(
      self, monkeypatch):
    real = table_entries.lookup

    def shortest(kind, entries, value):
      if kind not in ("origin", "origin6"):
        return real(kind, entries, value)
      hits = [e for e in entries if real(kind, [e], value) is not None]
      return min(hits, key=lambda e: e.key[1].prefixlen, default=None)
    monkeypatch.setattr(table_entries, "lookup", shortest)
    red = [p.stem for p in _cases("pass_the_longest", "pass_v6_the_longest")
           if _statuses(fwl_runner.run_case(pkt.load(p)))[
             "interpreter"] == "fail"]
    assert len(red) >= 2, red

  # The emitted program.

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _FILTERED + _MAPPED,
                           ids=lambda p: p.stem)
  def test_an_object_without_the_check_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(emitter, "_SVC_ORIGIN_CHECK", "")
    monkeypatch.setattr(emitter, "_SVC6_ORIGIN_CHECK", "")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,which,cut,paste", [
    # A source no prefix covers let through, with the frontend's number.
    ("pass_a_source_out_of_range_is_dropped", "_SVC_ORIGIN_CHECK",
     "    if (!on) {{\n      fwl_svc_stat(FWL_SVC_STAT_FILTERED);\n"
     "      return XDP_DROP;\n    }}\n    number = *on & "
     "FWL_SVC_NUMBER_MASK;",
     "    if (on) number = *on & FWL_SVC_NUMBER_MASK;"),
    # The number the origin gives not used.
    ("pass_an_origin_names_the_number_whose_backends_are_used",
     "_SVC_ORIGIN_CHECK", "    number = *on & FWL_SVC_NUMBER_MASK;",
     "    (void)on;"),
    # The flag misread: the check runs for affinity instead.
    ("pass_a_source_out_of_range_is_dropped", "_SVC_ORIGIN_CHECK",
     "  if (*sv & FWL_SVC_ORIGINS) {{", "  if (*sv & FWL_SVC_AFFINITY) {{"),
    # The number left out of the key: another number's prefixes admit.
    ("pass_another_numbers_origin_does_not_admit", "_SVC_ORIGIN_CHECK",
     ".number = number,", ".number = 8,"),
    # The destination classified instead of the source.
    ("pass_lb_from_outside_out_of_range_is_dropped", "_SVC_ORIGIN_CHECK",
     ".addr = f.saddr", ".addr = bpf_htonl(0xCB007100)"),
    # IPv6: the key's length covering nothing: no source admitted.
    ("pass_v6_source_in_range_is_translated", "_SVC6_ORIGIN_CHECK",
     "ok.prefixlen = 160;", "ok.prefixlen = 0;"),
    # IPv6: the source never copied into the key.
    ("pass_v6_the_longest_origin_prefix_decides", "_SVC6_ORIGIN_CHECK",
     "    fwl_svc6_cpy(ok.addr, f->saddr);\n", ""),
    # IPv6: the number the origin gives not used.
    ("pass_v6_local_lb_from_outside_reaches_this_nodes_backend",
     "_SVC6_ORIGIN_CHECK", "    number = *on & FWL_SVC_NUMBER_MASK;",
     "    (void)on;"),
  ])
  def test_a_broken_check_fails_on_bpf(self, monkeypatch, stem, which, cut,
                                       paste):
    text = getattr(emitter, which)
    assert text.count(cut) == 1, (which, cut)
    monkeypatch.setattr(emitter, which, text.replace(cut, paste))
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_an_origin_seed_in_another_layout_goes_red(self, monkeypatch):
    # The BPF oracle's seed of the trie with the number in network
    # order: what fd would write if its layout and the program's
    # disagreed. No source then finds its number's prefixes.
    real = table_entries.key_bytes

    def swapped(kind, key):
      raw = real(kind, key)
      if kind in ("origin", "origin6"):
        return raw[:4] + raw[4:8][::-1] + raw[8:]
      return raw
    monkeypatch.setattr(table_entries, "key_bytes", swapped)
    paths = _MAPPED + _cases("pass_a_source_in_range",
                             "pass_v6_source_in_range")
    red = [p.stem for p in paths
           if _statuses(fwl_runner.run_case(pkt.load(p)))["bpf"] == "fail"]
    assert len(red) == len(paths), red
