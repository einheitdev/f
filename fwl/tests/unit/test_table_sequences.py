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

from fwl import analyzer, bpf_runner, parser, pkt
from fwl import runner as fwl_runner

_CORPUS = Path(__file__).resolve().parent.parent / "corpus" / "27_tables"
_RUNTIME_CASES = sorted(_CORPUS.glob("seq_runtime_*.pkt"))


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

  def _step(self, add=None, dele=None):
    return pkt.PktStep(name="s", packet=None, expected={},
                       table_add=add or {}, table_del=dele or {})

  def test_adds_then_deletes_with_fds_semantics(self):
    tables = fwl_runner._canonical_tables({"t": ["10.0.0.5/24"]})
    assert tables == {"t": ["10.0.0.0/24"]}
    fwl_runner._apply_table_ops(
      tables, self._step(add={"t": ["10.0.0.0/24", "192.0.2.1/32"]})
    )
    assert tables["t"] == ["10.0.0.0/24", "192.0.2.1/32"]
    fwl_runner._apply_table_ops(
      tables, self._step(dele={"t": ["10.0.0.77/24", "198.51.100.1/32"]})
    )
    assert tables["t"] == ["192.0.2.1/32"]

  def test_a_write_to_a_new_name_creates_it(self):
    tables = {}
    fwl_runner._apply_table_ops(tables, self._step(add={"u": ["::1"]}))
    assert tables == {"u": ["::1/128"]}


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
