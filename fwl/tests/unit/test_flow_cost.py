"""fwl/tools/flow_cost.py: the policies it compares and its table."""
import pytest

from fwl import analyzer, bpf_runner, emitter, parser
from fwl.tools import flow_cost


@pytest.mark.parametrize("kind", sorted(flow_cost.KINDS))
def test_every_configuration_compiles_and_differs_only_in_records(kind):
  src = emitter.emit(analyzer.analyze(parser.parse(
    flow_cost.policy_source(kind))))
  assert ("fwl_flow_event" in src) == (kind != "off")
  assert ("#define FWL_FLOW_SAMPLE 8u" in src) == (kind == "sampled")


def test_the_frames_open_and_continue_a_flow():
  syn, ack = flow_cost.frame(1000, True), flow_cost.frame(1000, False)
  # Ethernet 14 + IPv4 20: the TCP header's ports, then its flags.
  assert syn[34:36] == ack[34:36] == (1000).to_bytes(2, "big")
  assert syn[47] & 0x02 and not ack[47] & 0x02


def test_the_table_says_the_price_over_off():
  rows = [{"kind": "off", "established_ns": 31, "new_ns": 206,
           "drained": 0},
          {"kind": "every", "established_ns": 31, "new_ns": 277,
           "drained": 2001}]
  table = flow_cost.format_table(rows)
  assert "| every | 31 | +0 | 277 | +71 | 2001 |" in table


@pytest.mark.skipif(not bpf_runner._can_load_bpf(),
                    reason="needs CAP_BPF to run BPF")
def test_a_small_run_records_what_it_should():
  every = flow_cost.measure_kind("every", 10, 50, 20, 20000)
  assert every["drained"] == 51
  limited = flow_cost.measure_kind("limited", 10, 150, 20, 20000)
  assert limited["drained"] == 100
  assert limited["stats"].get(1) == 51
  off = flow_cost.measure_kind("off", 10, 10, 5, 20000)
  assert off["drained"] == 0 and off["stats"] == {}
