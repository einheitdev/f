"""Policy tables (`kind = policy`, `(<local>, <peer>) in <table>`): the
entries, the language, and vacuity.

`tests/corpus/45_policy_tables` runs every case through the spec, the
interpreter and BPF_PROG_TEST_RUN. A policy table holds NetworkPolicy
admission as data -- (local identity, peer identity or `*`, protocol,
destination port block) -- so a thousand NetworkPolicies are a
thousand entries and two lookups rather than a thousand rule terms
(FWL_V04_SPEC.md § Policy over identities at scale). This file holds
the entry spellings and key layout (the same bytes `tests/test_tables.cc`
pins against fd's C++), what the language refuses, and planted defects
-- in the interpreter and in the emitted C -- each of which must turn a
corpus case red in the oracle it was planted in.
"""

from pathlib import Path

import pytest

from fwl import analyzer, ast, cli, emitter, interpreter
from fwl import parser, pkt, rulemeta, table_entries
from fwl import runner as fwl_runner
from fwl.errors import FwlException

from .test_services import _SKIP_NO_BPF, _statuses

_DIR = (Path(__file__).resolve().parent.parent / "corpus"
        / "45_policy_tables")
_CASES = sorted(_DIR.glob("*.pkt"))

_POLICY = """\
table ipcache {
  kind = cidr4
  value = ident
  max = 64
  source = "/var/lib/f/tables/ipcache.txt"
  writable = true
}
table pol {
  kind = policy
  max = 262144
  source = "/var/lib/f/tables/pol.txt"
  writable = true
}

endpoints pods

@tc_egress(pods)
allow if (pkt.endpoint, ident(pkt.src_ip, ipcache)) in pol
default drop
"""


def _program(text: str):
  return analyzer.analyze(parser.parse(text))


def _cases(*names: str) -> list[Path]:
  return [p for p in _CASES if p.stem.startswith(names)]


def _key(text):
  return table_entries.parse_policy_key(text)


class TestTheTables:
  """`policy` entries: spelling, layout, and what covers a packet."""

  # Pinned in tests/test_tables.cc against fd's codec.
  @pytest.mark.parametrize("text,raw", [
    ("5/300/tcp/80", "58000000" "05000000" "2c010000" "06" "0050" "00"),
    ("5/*/udp/8080-8087",
     "55000000" "05000000" "ffffffff" "11" "1f90" "00"),
    ("5/300/tcp", "48000000" "05000000" "2c010000" "06" "0000" "00"),
    ("5/300/any", "40000000" "05000000" "2c010000" "00" "0000" "00"),
  ])
  def test_the_key_layout(self, text, raw):
    assert table_entries.key_bytes("policy", _key(text)).hex() == raw

  @pytest.mark.parametrize("text,canonical", [
    ("5/300/tcp/80", "5/300/tcp/80"),
    ("5/*/udp/8080-8087", "5/*/udp/8080-8087"),
    ("5/300/tcp/0-65535", "5/300/tcp"),
    ("7/9/6/443", "7/9/tcp/443"),
    ("7/9/17", "7/9/udp"),
    ("5/300/47", "5/300/47"),
    ("0x10/4294967295/any", "16/*/any"),
    ("5/300/tcp/80-80", "5/300/tcp/80"),
  ])
  def test_canonical_spelling(self, text, canonical):
    e = table_entries.parse("policy", None, text)
    assert table_entries.text("policy", e) == canonical

  @pytest.mark.parametrize("text,match", [
    ("5/300/any/80", "no ports"),
    ("*/300/tcp", "cannot be `\\*`"),
    ("5/300/tcp/0", "port 0"),
    ("5/300/tcp/0-0", "port 0"),
    ("5/300/tcp/8081-8088", "aligned block"),
    ("5/300/tcp/90-80", "backwards"),
    ("5/300/tcp/65536", "outside"),
    ("5/300/0", "outside 1..255"),
    ("5/300/256", "outside 1..255"),
    ("5/300/icmp", "not any, tcp, udp"),
    ("5/300/47/80", "only tcp and udp"),
    ("5/300", "not a policy entry"),
    ("5/300/tcp/80/1", "not a policy entry"),
    ("5/300/tcp/80=1", "is a set"),
  ])
  def test_refusals(self, text, match):
    with pytest.raises(table_entries.EntryError, match=match):
      table_entries.parse("policy", None, text)

  def test_the_loader_knows_the_shape(self):
    # `.pkt` seeds are checked before the kind is known.
    for good in ("5/300/tcp/80", "5/*/any", "5/300/1"):
      table_entries.check_shape(good)
    with pytest.raises(ValueError):
      table_entries.check_shape("5/300/tcp/8081-8088")
    # An origin still reads as an origin.
    table_entries.check_shape("7/10.0.0.0/8=7")

  def test_a_block_covers_its_ports_and_no_others(self):
    k = _key("5/300/tcp/8080-8087")
    assert all(table_entries.policy_covers(k, 5, 300, 6, p)
               for p in range(8080, 8088))
    assert not table_entries.policy_covers(k, 5, 300, 6, 8079)
    assert not table_entries.policy_covers(k, 5, 300, 6, 8088)
    assert not table_entries.policy_covers(k, 5, 300, 17, 8080)
    assert not table_entries.policy_covers(k, 5, 300, 6, None)

  def test_any_peer_and_a_missing_peer(self):
    es = [table_entries.parse("policy", None, "5/*/tcp/80")]
    assert table_entries.lookup("policy", es, (5, 9, 6, 80)) is not None
    assert table_entries.lookup("policy", es, (5, None, 6, 80)) is not None
    es = [table_entries.parse("policy", None, "5/9/tcp/80")]
    assert table_entries.lookup("policy", es, (5, None, 6, 80)) is None
    assert table_entries.lookup("policy", es, (5, 0, 6, 80)) is None


class TestTheLanguage:
  """`kind = policy` and the pair that reads it."""

  def test_the_manifest_row(self):
    row = cli._manifest_tables(_program(_POLICY))["tables"]["pol"]
    assert row["kind"] == "policy" and "value" not in row
    assert row["referenced"] and row["writable"]

  def test_the_object_has_the_trie_and_two_lookups(self):
    text = emitter.emit(_program(_POLICY))
    assert "BPF_MAP_TYPE_LPM_TRIE" in text
    assert "fwl_tbl_1_pair(" in text
    assert "key->peer = 0xffffffffu;" in text
    helper = text[text.index("static __always_inline int fwl_tbl_1_pair"):]
    helper = helper[:helper.index("\n}\n")]
    assert helper.count("bpf_map_lookup_elem(&fwl_tbl_1, key)") == 2
    # The key in its per-CPU slot, declared once, never on the stack.
    assert text.count("} fwl_pair_key SEC") == 1
    assert "BPF_MAP_TYPE_PERCPU_ARRAY" in text
    assert "struct fwl_pol_key key" not in text

  def test_the_program_does_not_grow_with_the_table(self):
    small = emitter.emit(_program(_POLICY))
    big = emitter.emit(_program(_POLICY.replace("262144", "1048576")))
    assert small.replace("262144", "X") == big.replace("1048576", "X")

  def test_a_pair_reads_the_protocol_and_port(self):
    zp = _program(_POLICY).programs[0]
    fields = emitter._referenced_fields(zp)
    assert {ast.FIELD_PROTO, ast.FIELD_DST_PORT,
            ast.FIELD_SRC_IP} <= fields

  def test_the_rule_renders_as_written(self):
    rule = _program(_POLICY).programs[0].rules[0]
    assert rulemeta.render_condition(rule.condition) == (
      "(pkt.endpoint, ident(pkt.src_ip, ipcache)) in pol")

  def test_a_tunnel_read_renders_as_written(self):
    text = _POLICY.replace("ident(pkt.src_ip, ipcache)",
                           "ident(pkt.src_ip, ipcache, tunnel)")
    rule = _program(text).programs[0].rules[0]
    assert rulemeta.render_condition(rule.condition) == (
      "(pkt.endpoint, ident(pkt.src_ip, ipcache, tunnel)) in pol")

  def test_a_pair_reads_its_tables(self):
    names = {r.resolved for r in analyzer.table_refs(_program(_POLICY))}
    assert names == {"ipcache", "pol"}

  def test_the_endpoint_read_is_found_inside_a_pair(self):
    zp = _program(_POLICY).programs[0]
    assert len(list(analyzer.endpoint_reads(zp))) == 1

  def test_a_carried_read_is_found_inside_a_pair(self):
    text = _POLICY.replace("ident(pkt.src_ip, ipcache)",
                           "ident(pkt.src_ip, ipcache, tunnel)")
    zp = _program(text).programs[0]
    assert len(list(analyzer.carried_reads(zp))) == 1

  def test_a_pair_parses_beside_a_parenthesised_condition(self):
    text = _POLICY.replace(
      "allow if (pkt.endpoint, ident(pkt.src_ip, ipcache)) in pol",
      "allow if (pkt.endpoint == 5) and (pkt.endpoint, pkt.endpoint) "
      "in pol")
    _program(text)

  def test_a_policy_table_is_not_a_selector(self):
    with pytest.raises(FwlException, match="kind = policy"):
      _program(_POLICY.replace(
        "allow if (pkt.endpoint, ident(pkt.src_ip, ipcache)) in pol",
        "allow if ident(pkt.src_ip, ipcache) in pol"))


def _cut(old: str, new: str) -> str:
  """The pair template with `old` replaced; `old` must be in it once, so
  a template that changed cannot turn a planted defect into none."""
  text = emitter._POLICY_PAIR_TEMPLATE
  assert text.count(old) == 1, old
  return text.replace(old, new)


# Cases a defect in each part of the lookup turns red.
_PORTED = _cases("pass_another_port", "edge_port_block_excludes",
                 "pass_another_protocol",
                 "pass_protocol_entry_does_not_admit")
_ANY_PEER = _cases("pass_any_peer_admits", "edge_any_peer_admits",
                   "seq_runtime_any_peer")
_PEER = _cases("pass_exact_port", "pass_udp_entry", "pass_port_block_admits",
               "pass_isolated_pod_admits", "pass_endpoint_as_the_peer",
               "pass_ipv6_peer", "pass_tier2_branches",
               "pass_split_pipeline_reads")


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 45
    assert len(_PORTED) >= 5
    assert len(_ANY_PEER) >= 3
    assert len(_PEER) >= 8
    assert len(_cases("seq_")) >= 3
    assert len(_cases("fail_")) >= 9

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _PORTED, ids=lambda p: p.stem)
  def test_an_interpreter_ignoring_ports_and_protocols_goes_red(
      self, monkeypatch, path):
    real = table_entries.policy_covers

    def any_port(key, local, peer, proto, port):
      return real(key[:2] + (None, None, 0), local, peer, proto, port)
    monkeypatch.setattr(table_entries, "policy_covers", any_port)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _ANY_PEER, ids=lambda p: p.stem)
  def test_an_interpreter_without_any_peer_goes_red(self, monkeypatch,
                                                    path):
    real = table_entries.policy_covers

    def no_star(key, local, peer, proto, port):
      if peer == ast.POLICY_ANY_PEER:
        return False
      return real(key, local, peer, proto, port)
    monkeypatch.setattr(table_entries, "policy_covers", no_star)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  def test_an_interpreter_reading_a_missing_local_as_world_goes_red(
      self, monkeypatch):
    real = interpreter._read_ident
    monkeypatch.setattr(interpreter, "_read_ident",
                        lambda c, p, x: real(c, p, x) or 0)
    path = _DIR / "edge_local_read_without_its_address_is_false.pkt"
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  def test_an_interpreter_reading_an_unknown_port_as_0_goes_red(
      self, monkeypatch):
    real = table_entries.policy_covers
    monkeypatch.setattr(
      table_entries, "policy_covers",
      lambda k, a, b, pr, po: real(k, a, b, pr, 0 if po is None else po))
    path = _DIR / "edge_unknown_port_is_not_in_a_block_holding_0.pkt"
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  # The emitted program.

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _ANY_PEER, ids=lambda p: p.stem)
  def test_an_object_never_asking_any_peer_goes_red(self, monkeypatch,
                                                    path):
    monkeypatch.setattr(
      emitter, "_POLICY_PAIR_TEMPLATE",
      _cut("  if (bpf_map_lookup_elem(&{trie}, key)) return 1;\n", ""))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _PEER, ids=lambda p: p.stem)
  def test_an_object_never_asking_the_peer_goes_red(self, monkeypatch,
                                                    path):
    monkeypatch.setattr(
      emitter, "_POLICY_PAIR_TEMPLATE",
      _cut("  if (peer == {any}u) return 0;\n", "  return 0;\n"))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _PEER, ids=lambda p: p.stem)
  def test_an_object_asking_only_local_and_peer_goes_red(
      self, monkeypatch, path):
    # Every entry of these names a protocol: a key that stops at the
    # peer is shorter than all of them, and finds none.
    monkeypatch.setattr(emitter, "_PAIR_PLEN", "64u")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,field,value", [
    ("pass_another_port_drops", "_PAIR_PORT", "80"),
    ("pass_another_protocol_drops", "_PAIR_PROTO", "17"),
    ("pass_protocol_entry_does_not_admit_another_protocol",
     "_PAIR_PROTO", "6"),
  ])
  def test_an_object_asking_the_wrong_port_or_protocol_goes_red(
      self, monkeypatch, stem, field, value):
    monkeypatch.setattr(emitter, field, value)
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_an_object_reading_an_unknown_port_as_0_goes_red(
      self, monkeypatch):
    monkeypatch.setattr(emitter, "_PAIR_PLEN", "88u")
    path = _DIR / "edge_unknown_port_is_not_in_a_block_holding_0.pkt"
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_a_port_in_host_order_goes_red(self, monkeypatch):
    monkeypatch.setattr(
      emitter, "_POLICY_PAIR_TEMPLATE",
      _cut("key->port[0] = port >> 8;\n  key->port[1] = port & 0xff;",
           "key->port[0] = port & 0xff;\n  key->port[1] = port >> 8;"))
    red = [p.stem for p in _cases("pass_exact_port", "pass_port_block")
           if _statuses(fwl_runner.run_case(pkt.load(p)))["bpf"] == "fail"]
    assert len(red) == 3, red

  @_SKIP_NO_BPF
  def test_a_seed_in_another_layout_goes_red(self, monkeypatch):
    # The BPF oracle's seed with local and peer swapped: what fd would
    # write if its layout and the program's disagreed.
    real = table_entries.key_bytes

    def swapped(kind, key):
      raw = real(kind, key)
      if kind == "policy":
        return raw[:4] + raw[8:12] + raw[4:8] + raw[12:]
      return raw
    monkeypatch.setattr(table_entries, "key_bytes", swapped)
    red = [p.stem for p in _PEER
           if _statuses(fwl_runner.run_case(pkt.load(p)))["bpf"] == "fail"]
    assert len(red) == len(_PEER), red
