"""fwl/tools/zone_cost.py: the policies it compares and its table."""
import pytest

from fwl import analyzer, bpf_runner, emitter, parser
from fwl.tools import zone_cost


@pytest.mark.parametrize("policy", sorted(zone_cost.POLICIES))
@pytest.mark.parametrize("kind", sorted(zone_cost.KINDS))
def test_every_configuration_compiles_and_differs_only_in_what_it_asks(
    policy, kind):
  src = emitter.emit(analyzer.analyze(parser.parse(
    zone_cost.policy_source(policy, kind))))
  assert ("fwl_verdict_count" in src) == (kind in ("stats", "both"))
  assert ("fwl_drop_event" in src) == (kind not in ("off", "stats"))
  assert ("#define FWL_DROP_EVENTS_RATE 1000000ull" in src) == (
    kind == "drops_every")


def test_off_is_the_policy_without_a_block():
  assert "{" not in zone_cost.policy_source("minimal", "off")
  assert "zone wan = [wan0] { stats = on }" in zone_cost.policy_source(
    "minimal", "stats")


def test_the_frames_are_one_flows_and_a_dropped_ports():
  syn, ack = zone_cost.frame(443, True), zone_cost.frame(443, False)
  # Ethernet 14 + IPv4 20: the TCP header's ports, then its flags.
  assert syn[36:38] == ack[36:38] == (443).to_bytes(2, "big")
  assert syn[47] & 0x02 and not ack[47] & 0x02
  assert zone_cost.frame(23, True)[36:38] == (23).to_bytes(2, "big")


def test_the_table_says_the_price_over_off():
  rows = [{"kind": "off", "allowed_ns": 30, "dropped_ns": 80,
           "drained": 0},
          {"kind": "stats", "allowed_ns": 32, "dropped_ns": 81.6,
           "drained": 0}]
  table = zone_cost.format_table(rows)
  assert "| off | 30 |  | 80 |  | 0 |" in table
  assert "| stats | 32 | +2 | 82 | +2 | 0 |" in table


@pytest.mark.skipif(not bpf_runner._can_load_bpf(),
                    reason="needs CAP_BPF to run BPF")
def test_a_small_run_counts_and_records_what_it_should():
  both = zone_cost.measure_kind("gateway", "both", 20, 150, 50)
  # One SYN and twenty packets of its flow allowed; 150 dropped.
  assert both["verdicts"]["pass"]["packets"] == 21
  assert both["verdicts"]["drop"] == {"packets": 150, "bytes": 150 * 54}
  assert both["drained"] == 100
  assert both["drop_stats"] == {"recorded": 100, "suppressed": 50,
                                "lost": 0}
  every = zone_cost.measure_kind("minimal", "drops_every", 20, 150, 50)
  assert every["drained"] == 150 and every["verdicts"] == {}
  off = zone_cost.measure_kind("minimal", "off", 20, 150, 50)
  assert off["drained"] == 0 and off["drop_stats"] == {}
