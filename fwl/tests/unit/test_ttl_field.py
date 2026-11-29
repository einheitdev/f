"""`pkt.ttl`: the first field FWL reads that no rule could name before.

It exists for CONVERSATIONAL_RULES.md's off-path injection case. A
forged RST gets the 5-tuple right and the incidentals wrong, and the
hop count is the cheapest incidental to check -- but only once the
language can say it.

The case worth guarding is the gate. A frame with no IPv4 header leaves
the local at its zero default, so an ungated `pkt.ttl < 5` would match
every ARP frame on the wire: a rule about hop counts that quietly drops
everything else.
"""
import pytest

from fwl import analyzer, ast, emitter, interpreter, parser
from fwl.errors import FwlException


def _program(rule="drop if pkt.ttl < 5"):
  program = parser.parse(
    "zone wan = [eth0]\n\n@xdp(wan)\n\n" + rule + "\ndefault allow\n"
  )
  analyzer.analyze(program)
  return program


def _verdict(program, ttl, **over):
  packet = {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "proto": 17,
            "src_port": 1234, "dst_port": 53, "ttl": ttl}
  packet.update(over)
  return interpreter.evaluate(program.programs[0], packet)


def test_it_parses_as_a_field_and_compares_as_an_integer():
  program = _program()
  rule = program.programs[0].rules[0]
  assert rule.condition.field.name == ast.FIELD_TTL


@pytest.mark.parametrize("ttl,expect", [
  (64, "PASS"), (5, "PASS"), (4, "DROP"), (1, "DROP"),
])
def test_the_interpreter_compares_hop_counts(ttl, expect):
  assert _verdict(_program(), ttl).name == expect


def test_the_emitted_read_is_one_octet_at_a_fixed_offset():
  """No IHL walk and no second bounds check: it is in the fixed part."""
  c = emitter.emit(_program())
  assert "ttl = ip->ttl;" in c
  assert "__u8 ttl = 0;" in c


def test_the_comparison_is_gated_on_a_v4_header():
  """Ungated, `pkt.ttl < 5` would match every ARP frame on the wire."""
  c = emitter.emit(_program())
  assert "(v4_ok && (ttl < 5))" in c


def test_a_literal_above_one_octet_is_refused():
  with pytest.raises(FwlException) as excinfo:
    _program("drop if pkt.ttl == 300")
  assert "255" in str(excinfo.value)


def test_it_needs_no_protocol_guard():
  """An L3 field, like the addresses -- readable on any IPv4 frame."""
  program = _program("drop if pkt.ttl == 1")
  assert program.programs[0].rules[0].condition is not None


def test_ranges_and_lists_work_like_ports():
  assert _verdict(_program("drop if pkt.ttl in 1..8"), 4).name == "DROP"
  assert _verdict(_program("drop if pkt.ttl in 1..8"), 9).name == "PASS"
  assert _verdict(_program("drop if pkt.ttl in [1, 64]"), 64).name == "DROP"


def test_a_packet_that_does_not_say_reads_as_64():
  """What Linux sends, and what every corpus packet meant already.

  The builder writes 64 when a .pkt is silent. If the interpreter read
  nothing there instead, the two oracles would disagree about a packet
  neither of them was wrong about.
  """
  from fwl import pkt
  fields = pkt.parse_builder('udp(src_ip="10.0.0.1", dst_ip="10.0.0.2")')
  built = pkt.build_packet(fields)
  assert built.fields["ttl"] == 64
  # And the wire bytes agree: offset 22 is the TTL octet of an
  # untagged IPv4 frame (14 ethernet + 8 into the IP header).
  assert built.raw[22] == 64
