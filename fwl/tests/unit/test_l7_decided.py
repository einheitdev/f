"""A flow f-l7 allowed, forwarded across a reload by the rule that
allowed it (FWL_V04_SPEC.md § Layer 7, "A decided flow across a
reload").

An allowed flow's entry names the entry that decided it: `l7_rule`, its
index in the zone's ruleset, and beside it in `l7_released` its tag
(`l7_rules.entry_tag`: the way the entry forwards). The dispatch's case
of an entry is its index with its tag (and its index alone, for an
entry an f-l7 from before the tags wrote); a decided flow whose pair no
case is was decided by an entry that forwards another way than this
program's entry at that index, and is dropped
(`rule_moved`) until f-l7 writes the entry again, or forwarded the
bypass's way while f-l7 is gone in a zone that bypasses. Here: the BPF,
entry by entry against what the interpreter's model of the dispatch
says (`interpreter._l7_label_entry`), and the label the park writes
for a flow it bypasses. The BPF part needs CAP_BPF and skips without
it; run it as root in a network namespace of its own.
"""
import pytest

from fwl import analyzer, bpf_runner, emitter, interpreter, l7_abi
from fwl import l7_bench, l7_rules, parser
from fwl.interpreter import XdpAction

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

POLICY = """\
zone lan = [lan0]{attrs}
@xdp(lan)
drop if pkt.dst_port == 443 and tls.sni ends_with ".bad.example"
allow if pkt.dst_port == 443 and tls.sni == "a.good.example"
{third}
"""
# Closed: entry 2 another allow, then an explicit drop (entry 3).
CLOSED = POLICY.format(
  attrs="", third='allow if pkt.dst_port == 443 and tls.sni == '
  '"b.good.example"\ndrop')
# Bypass: the rules after the drop forward one way.
BYPASS = POLICY.format(attrs=" { l7_unavailable = bypass }", third="allow")

C, S = "10.0.0.2", "198.51.100.7"


def _zone(text):
  prog = analyzer.analyze(parser.parse(text))
  return prog, next(z for z in prog.programs if z.zone_name == "lan")


def _tags(text):
  _, zp = _zone(text)
  return l7_rules.ruleset_tags(zp, zp.l7_park.position)


class TestTheModel:
  """What the interpreter reads a label as (`_l7_label_entry`)."""

  def test_an_entry_by_its_index_and_tag(self):
    _, zp = _zone(CLOSED)
    tags = _tags(CLOSED)
    for k, t in enumerate(tags):
      assert interpreter._l7_label_entry(zp, (t << 8) | k) == k

  def test_by_its_index_alone_from_before_the_tags(self):
    _, zp = _zone(CLOSED)
    assert interpreter._l7_label_entry(zp, 1) == 1

  def test_another_ways_tag_is_none_of_the_cases(self):
    _, zp = _zone(CLOSED)
    tags = _tags(CLOSED)
    # Entry 1 allows, entry 0 drops: the drop's tag at 1 is no case.
    assert (interpreter._l7_label_entry(zp, (tags[0] << 8) | 1)
            == interpreter._L7_MOVED)
    # Entry 2 allows too: its tag at 1 is entry 1's own.
    assert tags[2] == tags[1]
    assert interpreter._l7_label_entry(zp, (tags[2] << 8) | 1) == 1
    # An index past the ruleset, tagged or not.
    assert (interpreter._l7_label_entry(zp, (tags[1] << 8) | 9)
            == interpreter._L7_MOVED)
    assert interpreter._l7_label_entry(zp, 9) == interpreter._L7_MOVED

  def test_undecided_is_none(self):
    _, zp = _zone(CLOSED)
    assert interpreter._l7_label_entry(zp, l7_abi.RULE_NONE) is None
    assert interpreter._l7_label_entry(zp, None) is None

  def test_the_bypass(self):
    _, zp = _zone(BYPASS)
    tags = _tags(BYPASS)
    k = zp.l7_park.bypass
    assert (interpreter._l7_label_entry(
      zp, (tags[k] << 8) | l7_abi.RULE_BYPASS) == k)
    assert interpreter._l7_label_entry(zp, l7_abi.RULE_BYPASS) == k
    assert (interpreter._l7_label_entry(
      zp, ((tags[k] ^ 1) << 8) | l7_abi.RULE_BYPASS)
      == interpreter._L7_MOVED)
    # A zone that does not bypass has no bypass case.
    _, closed = _zone(CLOSED)
    assert (interpreter._l7_label_entry(closed, l7_abi.RULE_BYPASS)
            == interpreter._L7_MOVED)

  def test_the_fail_mode_the_park_is_told_is_the_bypass_tag(self):
    _, zp = _zone(BYPASS)
    assert interpreter._l7_fail(zp) == _tags(BYPASS)[zp.l7_park.bypass]
    _, closed = _zone(CLOSED)
    assert interpreter._l7_fail(closed) == 0


def _bench(text):
  prog, _ = _zone(text)
  return l7_bench.L7Bench(emitter.emit_bundle(prog)["lan.bpf.c"])


def _allowed(rule, tag):
  return l7_abi.CtValue(state=0x81, l7_state=l7_abi.L7_ALLOW, l7_base=2,
                        l7_rule=rule, l7_released=tag)


def _labels(text):
  """Every label worth trying in the zone of `text`, with what the model
  says the dispatch does with it: the entry it forwards by, or
  `_L7_MOVED`."""
  _, zp = _zone(text)
  tags = _tags(text)
  out = []
  for k, t in enumerate(tags):
    out += [(k, t), (k, 0), (k, tags[(k + 1) % len(tags)])]
  out += [(9, tags[1]), (9, 0), (l7_abi.RULE_BYPASS, 0),
          (l7_abi.RULE_BYPASS, tags[1])]
  return [(rule, tag, interpreter._l7_label_entry(zp, (tag << 8) | rule))
          for rule, tag in out]


def _forwards(text, k):
  """What the dispatch's case of entry `k` does with a segment: PASS
  for an allow, DROP for a drop (the default allows)."""
  _, zp = _zone(text)
  rules = zp.rules[zp.l7_park.position:]
  if k >= len(rules):
    return XdpAction.PASS
  return (XdpAction.PASS if rules[k].action.value == "allow"
          else XdpAction.DROP)


@_SKIP_NO_BPF
class TestTheDispatch:
  @pytest.mark.parametrize("text", [CLOSED, BYPASS], ids=["closed", "bypass"])
  def test_each_label_as_the_model_reads_it(self, text):
    with _bench(text) as b:
      b.heartbeat(l7_bench.now_ns())
      for i, (rule, tag, entry) in enumerate(_labels(text)):
        sport = 40000 + i
        b.ct_put(C, S, sport, 443, _allowed(rule, tag))
        before = b.stats()
        action, _ = b.run(l7_bench.frame(C, S, sport, 443, seq=500,
                                         flags="PA", payload=b"x"))
        grew = {k: v - before[k] for k, v in b.stats().items()
                if v != before[k]}
        label = f"rule {rule} tag {tag:#06x}"
        if entry == interpreter._L7_MOVED:
          assert action == XdpAction.DROP, label
          assert grew == {"decided": 1, "rule_moved": 1}, (label, grew)
        else:
          assert action == _forwards(text, entry), label
          assert grew == {"decided": 1}, (label, grew)

  def test_a_denied_flow_is_dropped_whatever_its_label(self):
    tags = _tags(CLOSED)
    with _bench(CLOSED) as b:
      b.heartbeat(l7_bench.now_ns())
      for i, (rule, tag) in enumerate([(1, tags[1]), (1, 0), (2, tags[1]),
                                       (9, 0)]):
        sport = 41000 + i
        v = _allowed(rule, tag)
        b.ct_put(C, S, sport, 443, l7_abi.CtValue(
          state=v.state, l7_state=l7_abi.L7_DENY, l7_base=v.l7_base,
          l7_rule=rule, l7_released=tag))
        action, _ = b.run(l7_bench.frame(C, S, sport, 443, seq=500,
                                         flags="PA", payload=b"x"))
        assert action == XdpAction.DROP

  def test_f_l7_gone_a_moved_label_goes_the_bypass_way(self):
    tags = _tags(BYPASS)
    with _bench(BYPASS) as b:
      b.heartbeat(0)
      b.ct_put(C, S, 42000, 443, _allowed(1, tags[0]))
      before = b.stats()
      action, _ = b.run(l7_bench.frame(C, S, 42000, 443, seq=500,
                                       flags="PA", payload=b"x"))
      assert action == XdpAction.PASS
      assert b.stats()["rule_moved"] == before["rule_moved"]

  def test_f_l7_gone_closed_a_moved_label_is_dropped(self):
    tags = _tags(CLOSED)
    with _bench(CLOSED) as b:
      b.heartbeat(0)
      b.ct_put(C, S, 42001, 443, _allowed(1, tags[0]))
      action, _ = b.run(l7_bench.frame(C, S, 42001, 443, seq=500,
                                       flags="PA", payload=b"x"))
      assert action == XdpAction.DROP

  def test_the_park_writes_the_bypass_entrys_tag(self):
    """A pending flow f-l7 is gone for, in a zone that bypasses: allowed
    by the bypass, its entry labelled with the bypass entry's tag, which
    its next segment's case reads."""
    _, zp = _zone(BYPASS)
    tag = _tags(BYPASS)[zp.l7_park.bypass]
    with _bench(BYPASS) as b:
      b.heartbeat(0)
      b.run(l7_bench.frame(C, S, 42002, 443, seq=1, flags="S"))
      action, _ = b.run(l7_bench.frame(C, S, 42002, 443, seq=2, flags="PA",
                                       payload=b"\x16\x03\x01hello"))
      assert action == XdpAction.PASS
      e = b.ct(C, S, 42002, 443)
      assert (e.l7_state, e.l7_rule, e.l7_released) == (
        l7_abi.L7_ALLOW, l7_abi.RULE_BYPASS, tag)
      before = b.stats()
      action, _ = b.run(l7_bench.frame(C, S, 42002, 443, seq=20,
                                       flags="PA", payload=b"x"))
      assert action == XdpAction.PASS
      assert b.stats()["rule_moved"] == before["rule_moved"]
