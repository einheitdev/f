"""`remember <field> in <table>`: the front end and its refusals.

CONVERSATIONAL_RULES.md argues that every capability FWL has that no
other firewall language has reduces to one missing primitive -- a rule
being able to write state a later packet reads. This is that primitive's
compiler half.

What is worth protecting here is not that the verb parses. It is that
every way of writing a table that could not work is refused with a
reason: a prefix table has no meaning for a single remembered address,
a fed table would drop learned entries at its next reload, and a table
with neither a source nor a ttl is one nothing can ever fill or empty.
The emitter half does not exist yet, and the test that it fails loudly
rather than emitting a policy missing its writes is here too, because
a silently dropped action is the failure this project keeps finding.
"""
import pytest

from fwl import analyzer, ast, parser
from fwl.errors import FwlException


def _policy(kind="ipv4", feed="ttl = 60", key="pkt.src_ip",
            table="seen", read="drop if pkt.dst_ip in seen"):
  return (
    f"table seen {{\n"
    f"  kind = {kind}\n"
    f"  max = 1000\n"
    f"  {feed}\n"
    f"}}\n\n"
    f"zone wan = [eth0]\n\n"
    f"@xdp(wan)\n\n"
    f"remember {key} in {table}\n"
    f"{read}\n"
    f"default allow\n"
  )


def _analyzed(**kwargs):
  program = parser.parse(_policy(**kwargs))
  analyzer.analyze(program)
  return program


def test_remember_parses_into_a_rule_carrying_key_and_table():
  program = _analyzed()
  rules = [r for zp in program.programs for r in zp.rules
           if r.action == ast.Action.REMEMBER]
  assert len(rules) == 1
  assert rules[0].remember_key.name == "pkt.src_ip"
  assert rules[0].remember_table == "seen"


def test_a_written_table_declares_a_ttl_and_no_source():
  program = _analyzed()
  decl = program.tables[0]
  assert decl.ttl_s == 60
  assert decl.source is None


def test_ttl_and_source_together_are_refused():
  """A feed would overwrite what the policy learned."""
  src = _policy(feed='ttl = 60\n  source = "/etc/f/seen.txt"')
  with pytest.raises(FwlException) as excinfo:
    parser.parse(src)
  assert "either fed from a file or written by rules" in str(excinfo.value)


def test_neither_ttl_nor_source_is_refused():
  """Nothing could ever fill it, and nothing could ever empty it."""
  with pytest.raises(FwlException) as excinfo:
    parser.parse(_policy(feed="# nothing"))
  assert "neither 'source' nor 'ttl'" in str(excinfo.value)


def test_a_zero_ttl_is_refused():
  with pytest.raises(FwlException) as excinfo:
    parser.parse(_policy(feed="ttl = 0"))
  assert "can never be read back" in str(excinfo.value)


def test_remembering_into_a_prefix_table_is_refused():
  """One address has no prefix length, and inventing /32 would lie."""
  with pytest.raises(FwlException) as excinfo:
    _analyzed(kind="cidr4")
  assert "matches prefixes" in str(excinfo.value)
  assert "kind = ipv4" in str(excinfo.value)


def test_remembering_into_a_fed_table_is_refused():
  with pytest.raises(FwlException) as excinfo:
    _analyzed(feed='source = "/etc/f/seen.txt"')
  assert "vanish at the next reload" in str(excinfo.value)


def test_family_mismatch_is_refused():
  with pytest.raises(FwlException) as excinfo:
    _analyzed(kind="ipv6", read="drop if pkt.dst_ip6 in seen")
  assert "ipv4 address in a ipv6 table" in str(excinfo.value)


def test_unknown_target_names_the_declared_tables():
  with pytest.raises(FwlException) as excinfo:
    _analyzed(table="nosuch")
  message = str(excinfo.value)
  assert "unknown table 'nosuch'" in message
  assert "declared tables: seen" in message


def test_a_table_written_but_never_read_warns():
  """Every entry costs a map update and is read by nothing."""
  program = parser.parse(_policy(read="drop if pkt.proto == udp"))
  analyzer.analyze(program)
  assert any("remembered into but never matched" in w.message
             for w in program.warnings)


def test_the_emitter_refuses_rather_than_dropping_the_write():
  """The emitter half is unimplemented. It must say so.

  A policy that compiles with its `remember` silently discarded is a
  policy whose table never fills, whose reads never match, and whose
  rules therefore fail open -- with nothing anywhere saying why.
  """
  from fwl import emitter
  program = _analyzed()
  with pytest.raises((NotImplementedError, FwlException)) as excinfo:
    emitter.emit(program)
  assert "REMEMBER" in str(excinfo.value)
