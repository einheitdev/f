"""`writable = true`: which tables `fd` may change at runtime.

TABLES.md and DATA_SOURCES.md Decision 4: once a table can be changed
from outside, the bundle alone no longer says what the box enforces, so
the policy has to say which tables can be. The daemon refuses a runtime
write to any table the manifest does not mark writable; these tests hold
the compiler's half of that contract.
"""
import json

import pytest
from click.testing import CliRunner

from fwl import analyzer, cli, parser
from fwl.errors import FwlException


def _decl(extra: str, base: str = 'source = "/var/lib/f/t.txt"') -> str:
  return (
    "table t {\n"
    "  kind = cidr4\n"
    "  max = 16\n"
    f"  {base}\n"
    f"  {extra}\n"
    "}\n"
    "@xdp(eth0)\n"
    "drop if pkt.src_ip in t\n"
    "default allow\n"
  )


class TestTheDeclaration:
  """The attribute itself."""

  def test_a_table_is_not_writable_unless_it_says_so(self):
    program = parser.parse(_decl(""))
    assert program.tables[0].writable is False

  @pytest.mark.parametrize("value, want", [("true", True),
                                           ("false", False)])
  def test_true_and_false_mean_what_they_say(self, value, want):
    program = parser.parse(_decl(f"writable = {value}"))
    assert program.tables[0].writable is want

  @pytest.mark.parametrize("value", ["yes", "1", '"true"', "on"])
  def test_anything_else_is_refused_by_name(self, value):
    with pytest.raises(FwlException) as exc:
      parser.parse(_decl(f"writable = {value}"))
    assert "writable = true" in exc.value.error.message

  def test_a_table_rules_write_cannot_also_be_written_by_the_socket(self):
    with pytest.raises(FwlException) as exc:
      parser.parse(_decl("writable = true", base="ttl = 60"))
    assert "'ttl' and 'writable'" in exc.value.error.message

  def test_writable_does_not_change_the_program(self):
    # The datapath reads a trie either way. Writability is about who
    # may change the file, so it must not move a single emitted byte.
    from fwl import emitter
    plain = emitter.emit(analyzer.analyze(parser.parse(_decl(""))))
    writable = emitter.emit(
      analyzer.analyze(parser.parse(_decl("writable = true")))
    )
    assert plain == writable


class TestTheManifest:
  """What `fd` is told."""

  def _manifest(self, tmp_path, policy: str) -> dict:
    src = tmp_path / "p.fw"
    src.write_text(policy)
    out = tmp_path / "bundle"
    result = CliRunner().invoke(
      cli.main, ["compile", str(src), "--bundle", str(out)]
    )
    assert result.exit_code == 0, result.output
    return json.loads((out / "manifest.json").read_text())

  def test_the_manifest_says_which_tables_are_writable(self, tmp_path):
    m = self._manifest(tmp_path, _decl("writable = true"))
    assert m["tables"]["t"]["writable"] is True
    m = self._manifest(tmp_path, _decl(""))
    assert m["tables"]["t"]["writable"] is False

  def test_a_writable_table_is_still_external_and_persistent(self, tmp_path):
    # Runtime writes go through to the file, so the adoption argument
    # for EXTERNAL is unchanged: the map is reconciled to the file.
    m = self._manifest(tmp_path, _decl("writable = true"))
    assert m["tables"]["t"]["lifetime"] == "external"
    assert m["tables"]["t"]["map"] in m["persistent_maps"]
