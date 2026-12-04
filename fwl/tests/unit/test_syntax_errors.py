"""Syntax errors in FWL's words, not Lark's terminal names."""
import pytest

from fwl import parser
from fwl.errors import FwlException

def _error(source: str) -> str:
  with pytest.raises(FwlException) as info:
    parser.parse(source)
  return info.value.error.format()

def test_a_zone_after_a_block_says_where_it_goes():
  source = ("zone mgmt = [eth0]\n\n@xdp(mgmt)\ndefault drop\n"
            "zone lan = [lan0]\n@xdp(lan)\ndefault drop\n")
  assert _error(source) == (
    "error: 5:1: zone declarations must come before the first block: "
    "move `zone lan = [lan0]` above line 3 (`@xdp(mgmt)`)")

@pytest.mark.parametrize("decl", [
  "table t { kind = cidr4 max = 10 source = \"t.txt\" }",
  "endpoints pods",
])
def test_every_declaration_after_a_block(decl):
  message = _error(f"@xdp(eth0)\nallow\n{decl}\n")
  assert "declarations must come before the first block" in message
  assert "above line 1" in message

def test_a_rule_outside_any_block():
  message = _error("# policy\nallow if pkt.proto == tcp\n")
  assert "a rule belongs in a block" in message
  assert "@xdp(" in message

def test_a_misspelt_field_is_named_with_a_suggestion():
  message = _error("@xdp(eth0)\nallow if pkt.dport == 22\n")
  assert "`pkt.dport` is not a field" in message
  assert "`pkt.dst_port`" in message

def test_a_misspelt_action_lists_what_may_stand_there():
  message = _error("@xdp(eth0)\nalow if pkt.dst_port == 22\n")
  assert message.startswith("error: 2:1: unexpected `alow`; expected ")
  assert "a rule (allow, drop" in message
  assert "`default`" in message

@pytest.mark.parametrize("source", [
  "@xdp(eth0)\nalow\n",
  "@xdp(eth0)\nallow if pkt.dst_port ==\ndrop\n",
  "zone a = [eth0\n",
  "allow\n",
  "@xdp(eth0)\nallow if pkt.dst_port == 22 ;\n",
])
def test_no_grammar_internals_leak(source):
  message = _error(source)
  for internal in ("__ANON", "$END", "Token(", "Expected one of",
                   "_FIELD", "TC_HOOK"):
    assert internal not in message, message

def test_the_end_of_the_file_is_said_as_such():
  assert _error("zone a = [eth0\n") == (
    "error: 1:11: the file ends here; expected `,` or `]`")
