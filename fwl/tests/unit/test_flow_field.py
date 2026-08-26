"""`flow.<field>`: what the first packet of this flow carried.

This is the capability CONVERSATIONAL_RULES.md opens with. An injected
RST or a forged DNS reply gets the 5-tuple right and the incidentals
wrong, because it comes from a machine that is not on the path. No
firewall language can say "this packet's TTL disagrees with the rest of
its flow", because a ruleset has nowhere to keep the rest of the flow.

The case that decides whether it works is the OPENING packet. Lookup
must happen before insert, or the packet that creates the record is
also judged against it, every flow's first packet compares itself to
itself, and the rule can never fire for the case it exists to catch.
"""
import subprocess

import pytest

from fwl import analyzer, emitter, interpreter, parser
from fwl.errors import FwlException


def _program(rule="drop if pkt.ttl != flow.ttl"):
  program = parser.parse(
    "zone wan = [eth0]\n\n@xdp(wan)\n\n" + rule + "\ndefault allow\n"
  )
  analyzer.analyze(program)
  return program


def _shot(program, store, ttl, src="10.0.0.1"):
  packet = {"src_ip": src, "dst_ip": "10.0.0.2", "proto": 6,
            "src_port": 1234, "dst_port": 80, "ttl": ttl}
  return interpreter.evaluate(
    program.programs[0], packet, {}, {}, None, None, None, store
  ).name


def test_the_opening_packet_defines_the_baseline():
  """It must not be judged against the record it just created."""
  program, store = _program(), {}
  assert _shot(program, store, 64) == "PASS"
  assert store[("10.0.0.1", "10.0.0.2", 1234, 80, 6)] == {"ttl": 64}


def test_a_later_packet_that_agrees_passes():
  program, store = _program(), {}
  _shot(program, store, 64)
  assert _shot(program, store, 64) == "PASS"


def test_a_packet_from_off_the_path_is_caught():
  """The whole point: same 5-tuple, wrong hop count."""
  program, store = _program(), {}
  _shot(program, store, 64)
  assert _shot(program, store, 51) == "DROP"


def test_equality_is_also_false_on_the_opening_packet():
  """False in BOTH directions when there is no record.

  `==` has nothing to match, just as `!=` has nothing to differ from.
  Reading "no record yet" out of either would be an answer to a
  question the comparison cannot ask.
  """
  program, store = _program("drop if pkt.ttl == flow.ttl"), {}
  assert _shot(program, store, 64) == "PASS"
  assert _shot(program, store, 64) == "DROP"


def test_different_flows_keep_different_records():
  program, store = _program(), {}
  _shot(program, store, 64, src="10.0.0.1")
  _shot(program, store, 12, src="10.0.0.9")
  assert _shot(program, store, 64, src="10.0.0.1") == "PASS"
  assert _shot(program, store, 64, src="10.0.0.9") == "DROP"


def test_a_mismatched_pair_is_refused():
  with pytest.raises(FwlException) as excinfo:
    _program("drop if pkt.src_ip != flow.ttl")
  assert "remembered form of 'pkt.ttl'" in str(excinfo.value)


def test_ordering_against_a_flow_field_is_refused():
  with pytest.raises(FwlException) as excinfo:
    _program("drop if pkt.ttl < flow.ttl")
  assert "not defined between" in str(excinfo.value)


def test_the_emitted_lookup_precedes_the_insert():
  """The ordering IS the semantics, so it is pinned here."""
  c = emitter.emit(_program())
  lookup = c.index("bpf_map_lookup_elem(&fwl_flow")
  insert = c.index("bpf_map_update_elem(&fwl_flow")
  assert lookup < insert
  assert "BPF_NOEXIST" in c
  assert "(flow_ok && (ttl != flow_ttl))" in c


def test_the_record_map_is_lru_and_flow_keyed():
  c = emitter.emit(_program())
  assert "BPF_MAP_TYPE_LRU_HASH" in c
  assert "} fwl_flow SEC(\".maps\");" in c
  # Program-dependent, like a table. A unit that never reads
  # flow.<field> declares no such map, and naming it in the manifest
  # would send `fd` looking for a pin no object contains.
  assert "fwl_flow" in emitter.persistent_map_names(_program())
  assert "fwl_flow" not in emitter.persistent_map_names()
  plain = parser.parse(
    "zone wan = [eth0]\n\n@xdp(wan)\n\n"
    "drop if pkt.src_ip == 10.0.0.1\ndefault allow\n"
  )
  analyzer.analyze(plain)
  assert "fwl_flow" not in emitter.persistent_map_names(plain)


def test_the_five_tuple_is_extracted_even_if_no_rule_compares_it():
  """The record is keyed by it whether or not the policy reads it.

  Leaving any of the six out emits C naming a variable nothing
  declared -- which is exactly how `remember` broke on the rig.
  """
  c = emitter.emit(_program())
  for local in ("src_ip", "dst_ip", "src_port", "dst_port", "proto"):
    assert local in c


@pytest.mark.skipif(
  subprocess.run(["which", "clang"], capture_output=True).returncode != 0,
  reason="clang is not installed")
def test_the_generated_c_compiles(tmp_path):
  source = tmp_path / "flow.bpf.c"
  source.write_text(emitter.emit(_program()))
  result = subprocess.run(
    ["clang", "-O2", "-g", "-target", "bpf", "-D__TARGET_ARCH_x86",
     "-mcpu=v3", "-I/usr/include/x86_64-linux-gnu",
     "-c", str(source), "-o", str(tmp_path / "flow.bpf.o")],
    capture_output=True, text=True)
  assert result.returncode == 0, result.stderr
