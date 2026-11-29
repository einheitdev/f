"""A `.pkt` sequence step can change a table before its packet.

TABLES.md "The oracle problem": a single-packet case cannot tell a
lookup that reads the live map from one that reads a snapshot taken at
load, because both see the seeded contents. A sequence that writes the
table between two packets can. These tests hold the harness to that:
each runtime-write case must FAIL once its writes are taken away, in
every oracle that runs, and the BPF runner must really write the map
between runs rather than only at load.
"""
import dataclasses
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, parser, pkt, table_entries
from fwl import runner as fwl_runner

_CORPUS_ROOT = Path(__file__).resolve().parent.parent / "corpus"
_CORPUS = _CORPUS_ROOT / "27_tables"
_IDENTITIES = _CORPUS_ROOT / "29_identities"
_RUNTIME_CASES = sorted(
  list(_CORPUS.glob("seq_runtime_*.pkt"))
  + list(_IDENTITIES.glob("seq_runtime_*.pkt"))
)


def _without_writes(case: pkt.PktCase) -> pkt.PktCase:
  """The same case with every step's table_add / table_del removed."""
  steps = tuple(
    dataclasses.replace(s, table_add={}, table_del={})
    for s in case.sequence
  )
  return dataclasses.replace(case, sequence=steps)


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


class TestTheFormat:
  """What a step may say."""

  def _load(self, tmp_path, step_extra: str) -> pkt.PktCase:
    path = tmp_path / "c.pkt"
    path.write_text(
      'name: "x"\n'
      "source_fw: |\n"
      "  table t {\n"
      "    kind = cidr4\n"
      "    max = 8\n"
      '    source = "/x"\n'
      "  }\n"
      "  @xdp(eth0)\n"
      "  drop if pkt.src_ip in t\n"
      "  default allow\n"
      "sequence:\n"
      "  - name: s\n"
      f"{step_extra}"
      '    builder: tcp(src_ip="10.0.0.1")\n'
      "    expected: { bpf_action: drop }\n"
    )
    return pkt.load(path)

  def test_a_step_carries_its_writes(self, tmp_path):
    case = self._load(
      tmp_path,
      "    table_add:\n      t: [\"10.0.0.0/8\"]\n"
      "    table_del:\n      t: [\"10.1.0.0/16\"]\n",
    )
    step = case.sequence[0]
    assert step.table_add == {"t": ["10.0.0.0/8"]}
    assert step.table_del == {"t": ["10.1.0.0/16"]}

  def test_a_step_without_writes_has_none(self, tmp_path):
    step = self._load(tmp_path, "").sequence[0]
    assert not step.table_add and not step.table_del

  @pytest.mark.parametrize("extra", [
    "    table_add:\n      t: [\"not-an-address\"]\n",
    "    table_add:\n      t: []\n",
    "    table_add: [\"10.0.0.0/8\"]\n",
    "    table_put:\n      t: [\"10.0.0.0/8\"]\n",
  ])
  def test_a_write_that_cannot_land_is_refused_at_load(self, tmp_path,
                                                       extra):
    with pytest.raises(ValueError):
      self._load(tmp_path, extra)


class TestTheInterpreterModel:
  """The table contents the interpreter carries across steps."""

  POLICY = (
    "table t {\n kind = cidr4\n max = 8\n source = \"/t\"\n}\n"
    "table u {\n kind = cidr6\n max = 8\n source = \"/u\"\n}\n"
    "table c {\n kind = cidr4\n value = ident\n max = 8\n"
    " source = \"/c\"\n}\n"
    "table s {\n kind = ident\n max = 8\n source = \"/s\"\n}\n"
    "@xdp(eth0)\n"
    "drop if pkt.src_ip in t\n"
    "drop if pkt.src_ip6 in u\n"
    "allow if ident(pkt.src_ip, c) in s\n"
    "default allow\n"
  )

  def _program(self):
    return analyzer.analyze(parser.parse(self.POLICY))

  def _step(self, add=None, dele=None):
    return pkt.PktStep(name="s", packet=None, expected={},
                       table_add=add or {}, table_del=dele or {})

  def test_adds_then_deletes_with_fds_semantics(self):
    program = self._program()
    tables = fwl_runner._canonical_tables(program, {"t": ["10.0.0.5/24"]})
    assert tables == {"t": ["10.0.0.0/24"]}
    fwl_runner._apply_table_ops(
      program, tables,
      self._step(add={"t": ["10.0.0.0/24", "192.0.2.1/32"]}),
    )
    assert tables["t"] == ["10.0.0.0/24", "192.0.2.1/32"]
    fwl_runner._apply_table_ops(
      program, tables,
      self._step(dele={"t": ["10.0.0.77/24", "198.51.100.1/32"]}),
    )
    assert tables["t"] == ["192.0.2.1/32"]

  def test_a_write_to_an_empty_table_creates_it(self):
    tables = {}
    fwl_runner._apply_table_ops(
      self._program(), tables, self._step(add={"u": ["::1"]})
    )
    assert tables == {"u": ["::1/128"]}

  def test_adding_a_present_key_changes_its_value_in_place(self):
    # A relabelled pod keeps its address; only the identity moves. Two
    # entries for one key would leave the oracle choosing between them.
    program = self._program()
    tables = fwl_runner._canonical_tables(
      program, {"c": ["10.0.0.5/32=7", "10.0.0.6 8"]}
    )
    assert tables["c"] == ["10.0.0.5/32=7", "10.0.0.6/32=8"]
    fwl_runner._apply_table_ops(
      program, tables, self._step(add={"c": ["10.0.0.5=9"]})
    )
    assert tables["c"] == ["10.0.0.5/32=9", "10.0.0.6/32=8"]

  def test_del_names_keys_and_refuses_a_value(self):
    program = self._program()
    tables = fwl_runner._canonical_tables(program, {"c": ["10.0.0.5=7"]})
    with pytest.raises(table_entries.EntryError):
      fwl_runner._apply_table_ops(
        program, tables, self._step(dele={"c": ["10.0.0.5=7"]})
      )
    fwl_runner._apply_table_ops(
      program, tables, self._step(dele={"c": ["10.0.0.5"]})
    )
    assert tables["c"] == []

  def test_identities_canonicalise_as_integers(self):
    program = self._program()
    tables = fwl_runner._canonical_tables(program, {"s": ["0x10", "16"]})
    assert tables["s"] == ["16"]


class TestTheBpfModel:
  """The map writes the BPF oracle makes between runs."""

  POLICY = (
    "table a {\n kind = cidr4\n max = 8\n source = \"/a\"\n}\n"
    "table b {\n kind = cidr6\n max = 8\n source = \"/b\"\n}\n"
    "@xdp(eth0)\n"
    "drop if pkt.src_ip in a\n"
    "drop if pkt.src_ip6 in b\n"
    "default allow\n"
  )

  def test_each_write_goes_to_its_own_tables_map(self):
    program = analyzer.analyze(parser.parse(self.POLICY))
    step = pkt.PktStep(
      name="s", packet=None, expected={},
      table_add={"a": ["10.0.0.5/8"], "b": ["2001:db8::/32"]},
      table_del={"a": ["192.0.2.1"]},
    )
    updates, deletes = fwl_runner._build_table_map_ops(program, step)
    assert set(updates) == {"fwl_tbl_0", "fwl_tbl_1"}
    (key,) = updates["fwl_tbl_0"]
    # prefixlen host-order, then the address with host bits cleared.
    assert key == bytes([8, 0, 0, 0, 10, 0, 0, 0])
    (key6,) = updates["fwl_tbl_1"]
    assert len(key6) == 20
    assert deletes == {"fwl_tbl_0": [bytes([32, 0, 0, 0, 192, 0, 2, 1])]}

  def test_value_and_identity_keys_have_fds_layouts(self):
    policy = (
      "table c {\n kind = cidr4\n value = ident\n max = 8\n"
      " source = \"/c\"\n}\n"
      "table s {\n kind = ident\n max = 8\n source = \"/s\"\n}\n"
      "table p {\n kind = port\n max = 8\n source = \"/p\"\n}\n"
      "table h {\n kind = ipv4\n max = 8\n source = \"/h\"\n}\n"
      "@xdp(eth0)\n"
      "drop if pkt.src_ip in h\n"
      "allow if ident(pkt.src_ip, c) in s and pkt.proto == tcp"
      " and pkt.dst_port in p\n"
      "default drop\n"
    )
    program = analyzer.analyze(parser.parse(policy))
    step = pkt.PktStep(
      name="s", packet=None, expected={},
      table_add={"c": ["10.0.0.0/8=258"], "s": ["258"], "p": ["443"],
                 "h": ["192.0.2.1"]},
    )
    updates, _ = fwl_runner._build_table_map_ops(program, step)
    # An LPM key and a host-order u32 value.
    assert updates["fwl_tbl_0"] == {
      bytes([8, 0, 0, 0, 10, 0, 0, 0]): (258).to_bytes(4, "little"),
    }
    # A host-order u32 identity key with a presence byte.
    assert updates["fwl_tbl_1"] == {(258).to_bytes(4, "little"): b"\x01"}
    # A host-order u16 port.
    assert updates["fwl_tbl_2"] == {(443).to_bytes(2, "little"): b"\x01"}
    # The bare address, network order: a hash has no prefix length.
    assert updates["fwl_tbl_3"] == {bytes([192, 0, 2, 1]): b"\x01"}

  def test_a_wrong_family_write_is_ignored_like_a_wrong_family_seed(self):
    program = analyzer.analyze(parser.parse(self.POLICY))
    step = pkt.PktStep(name="s", packet=None, expected={},
                       table_add={"a": ["2001:db8::/32"]})
    assert fwl_runner._build_table_map_ops(program, step) == ({}, {})


class TestTheCorpusIsNotVacuous:
  """Plant the defect: take the writes away and require red."""

  def test_there_are_runtime_cases(self):
    assert len(_RUNTIME_CASES) >= 6

  @pytest.mark.parametrize("path", _RUNTIME_CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  @pytest.mark.parametrize("path", _RUNTIME_CASES, ids=lambda p: p.stem)
  def test_without_its_writes_every_case_fails(self, path):
    result = fwl_runner.run_case(_without_writes(pkt.load(path)))
    statuses = _statuses(result)
    # The interpreter always runs; the BPF oracle runs when this
    # process can load programs, and must then fail as well -- an
    # oracle that passes without the writes is not reading them.
    assert statuses["interpreter"] == "fail", statuses
    assert statuses["bpf"] in ("fail", "skip"), statuses

  @pytest.mark.skipif(
    not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF"
  )
  @pytest.mark.parametrize("path", _RUNTIME_CASES, ids=lambda p: p.stem)
  def test_a_runner_that_writes_only_at_load_fails_on_bpf(
    self, path, monkeypatch
  ):
    # The defect this harness must catch in itself: step writes
    # accepted and dropped by the BPF runner, while the interpreter
    # applies them. The BPF oracle alone has to go red.
    real = bpf_runner.run_sequence

    def at_load_only(*args, **kwargs):
      kwargs.pop("step_map_ops", None)
      return real(*args, **kwargs)

    monkeypatch.setattr(bpf_runner, "run_sequence", at_load_only)
    result = fwl_runner.run_case(pkt.load(path))
    assert _statuses(result)["bpf"] == "fail"


class TestTheMissRuleIsPinned:
  """Plant defects in what a lookup reads and require red."""

  _MISS_CASES = [
    _IDENTITIES / "edge_miss_reads_the_reserved_identity.pkt",
    _IDENTITIES / "edge_ident_equals_zero_is_a_miss.pkt",
    _IDENTITIES / "seq_runtime_world_selector_gains_identity_zero.pkt",
  ]
  _EXCEPT_CASES = [
    _IDENTITIES / "edge_more_specific_prefix_carries_its_own_identity.pkt",
    _IDENTITIES / "seq_runtime_except_added_and_removed.pkt",
  ]

  @pytest.mark.parametrize("path", _MISS_CASES, ids=lambda p: p.stem)
  def test_a_different_miss_identity_fails_every_oracle(
    self, path, monkeypatch
  ):
    # The emitter and the interpreter both read ast.IDENT_MISS, so this
    # moves the miss rule in both at once: the cases must notice in
    # each oracle that runs, or they never tested the rule at all.
    monkeypatch.setattr(ast, "IDENT_MISS", 0xFFFFFFFE)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses
    assert statuses["bpf"] in ("fail", "skip"), statuses

  @pytest.mark.parametrize("path", _EXCEPT_CASES, ids=lambda p: p.stem)
  def test_a_first_match_lookup_fails_against_the_kernels_trie(
    self, path, monkeypatch
  ):
    # An interpreter that read the FIRST covering entry rather than the
    # longest would agree with itself and be wrong about the kernel's
    # trie. Each case here lists the covering /16 before the /24 that
    # also covers its address, so a first-match reading gets it wrong.
    real = table_entries.lookup

    def first_match(kind, entries, value):
      for e in entries:
        if real(kind, [e], value) is not None:
          return e
      return None

    monkeypatch.setattr(table_entries, "lookup", first_match)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses
