"""Unit tests for runner helper functions."""
from fwl import interpreter, runner


class TestCheckCounterChanges:
  def test_matching_counters_pass(self):
    assert runner._check_counter_changes(
      {"a": 1, "b": 0}, {"a": 1}
    ) == ""

  def test_mismatched_counter(self):
    diff = runner._check_counter_changes({"a": 2}, {"a": 1})
    assert "counter 'a'" in diff

  def test_missing_treated_as_zero(self):
    assert runner._check_counter_changes({"a": 0}, {}) == ""

  def test_expected_nonzero_absent(self):
    diff = runner._check_counter_changes({"a": 1}, {})
    assert "counter 'a'" in diff


class TestParseCounterTable:
  def test_parses_table(self):
    c = ("// fwl_counter_table:\n"
         "//   0\tssh\n//   1\thttp\n")
    assert runner._parse_counter_table(c) == {
      "ssh": 0, "http": 1
    }

  def test_empty(self):
    assert runner._parse_counter_table("int main(){}") == {}


class TestSlotDeltasToNamed:
  def test_converts(self):
    assert runner._slot_deltas_to_named(
      {0: 3, 1: 7}, {"ssh": 0, "http": 1}
    ) == {"ssh": 3, "http": 7}


class TestCheckLogEvents:
  def _ev(self, **kw):
    defaults = dict(
      zone="lan", rule_index=0, proto="tcp", src_ip="1.1.1.1",
      dst_ip="2.2.2.2", src_port=12345, dst_port=80,
      syn=False, ack=False,
    )
    defaults.update(kw)
    return interpreter.LogEvent(**defaults)

  def test_matching_pass(self):
    assert runner._check_log_events(
      [{"rule_index": 0}], [self._ev()]
    ) == ""

  def test_zone_matches(self):
    assert runner._check_log_events(
      [{"zone": "lan", "rule_index": 0}], [self._ev()]
    ) == ""

  def test_zone_mismatch(self):
    # The defect this field exists for: same rule index, other zone.
    diff = runner._check_log_events(
      [{"zone": "wan", "rule_index": 0}], [self._ev(zone="lan")]
    )
    assert "zone" in diff

  def test_count_mismatch(self):
    diff = runner._check_log_events([{"rule_index": 0}], [])
    assert "count mismatch" in diff

  def test_field_mismatch(self):
    diff = runner._check_log_events(
      [{"dst_port": 443}], [self._ev(dst_port=80)]
    )
    assert "dst_port" in diff

  def test_empty_expected_passes(self):
    assert runner._check_log_events([], [self._ev()]) == ""


class TestSequenceOraclesHonourIngressZone:
  """A `sequence:` case must run against the zone it names.

  Both single-packet oracles resolved `ingress_zone` through
  `_zone_program` and neither sequence oracle did, so a multi-zone
  sequence silently ran against whichever @xdp block came first. Both
  oracles ignored it identically, so the differential comparison
  agreed perfectly while measuring a program the case never named —
  the failure mode this harness exists to prevent, one level up from
  the case that finds it.

  Asserted on the shared selector rather than by running BPF, so it
  holds unprivileged too.
  """

  SOURCE = (
    "zone lan = [lan0]\n"
    "zone wan = [wan0]\n"
    "\n"
    "@xdp(lan)\n"
    "drop if pkt.proto == udp\n"
    "default allow\n"
    "\n"
    "@xdp(wan)\n"
    "allow if pkt.proto == udp\n"
    "default drop\n"
  )

  def _program(self):
    from fwl import analyzer, parser
    return analyzer.analyze(parser.parse(self.SOURCE))

  def test_selector_picks_the_named_block(self):
    picked = runner._zone_program(self._program(), "wan")
    assert [zp.zone_name for zp in picked.programs] == ["wan"]

  def test_selector_defaults_to_the_whole_program(self):
    whole = runner._zone_program(self._program(), None)
    assert [zp.zone_name for zp in whole.programs] == ["lan", "wan"]

  def test_both_sequence_oracles_call_the_selector(self):
    """The regression guard: the call sites, not just the selector.

    A source-level check because the defect was an ABSENT call, and
    nothing about the oracles' output distinguished it — they agreed
    with each other on the wrong program.
    """
    import inspect
    # The BPF oracle's inputs are built by `_seq_bpf_inputs`, which the
    # XDP NodePort oracle shares.
    for fn in (runner._seq_interpreter_oracle, runner._seq_bpf_inputs):
      src = inspect.getsource(fn)
      # IV-A4: the selector also takes the case's hook, so an endpoints
      # zone's two programs are told apart the same way zones are.
      assert ("_zone_program(program, case.ingress_zone, case.hook)"
              in src), (
        f"{fn.__name__} does not resolve ingress_zone; a multi-zone "
        "sequence case will run against the wrong @xdp block"
      )

  def test_an_unknown_zone_is_named_not_ignored(self):
    import pytest
    with pytest.raises(ValueError, match="matches no @xdp block"):
      runner._zone_program(self._program(), "dmz")


class TestTier2RateLimitStateRouting:
  """Seeded Tier 2 buckets must reach the map the program reads.

  A .pkt spells the key as the bare rate_limit() call index. The BPF
  oracle needs it as a map name, the interpreter needs it tagged. Get
  either wrong and the state lands nowhere: the oracle sees an empty
  bucket, the case passes, and it has tested nothing.
  """

  SOURCE = (
    "@xdp(eth0)\n"
    "\n"
    "def firewall(pkt):\n"
    "  if pkt.proto == tcp and pkt.src_ip in 0.0.0.0/0:\n"
    "    if rate_limit(3, per=src_ip):\n"
    "      drop\n"
    "  allow\n"
  )

  TIER1 = (
    "@xdp(eth0)\n"
    "drop limited by rate_limit(3, per=src_ip)\n"
  )

  def _program(self, source):
    from fwl import analyzer, parser
    return analyzer.analyze(parser.parse(source))

  def test_bpf_seed_names_the_tier2_map(self):
    from fwl import runner
    init = runner._build_map_init(
      self._program(self.SOURCE), {0: {"1.2.3.4": 3}})
    assert "fwl_rl_t2_0" in init
    assert "fwl_rl_map_0" not in init

  def test_bpf_seed_still_names_the_tier1_map(self):
    from fwl import runner
    init = runner._build_map_init(
      self._program(self.TIER1), {0: {"1.2.3.4": 3}})
    assert "fwl_rl_map_0" in init
    assert "fwl_rl_t2_0" not in init

  def test_interpreter_state_is_tagged_for_tier2(self):
    from fwl import interpreter, pkt, runner
    case = pkt.PktCase.__new__(pkt.PktCase)
    object.__setattr__(case, "state", {0: {"1.2.3.4": 3}})
    out = runner._private_rl_state(case, self._program(self.SOURCE))
    assert interpreter.rl_call_state_key(0) in out
    assert 0 not in out

  def test_interpreter_state_is_untouched_for_tier1(self):
    from fwl import pkt, runner
    case = pkt.PktCase.__new__(pkt.PktCase)
    object.__setattr__(case, "state", {0: {"1.2.3.4": 3}})
    out = runner._private_rl_state(case, self._program(self.TIER1))
    assert 0 in out

  def test_pkt_accepts_a_tier2_call_index(self):
    from fwl import pkt
    assert 0 in pkt._rate_limit_rule_indices(self.SOURCE)

  def test_pkt_rejects_an_index_with_no_limiter(self):
    from fwl import pkt
    assert 1 not in pkt._rate_limit_rule_indices(self.SOURCE)


class TestRunCaseWithoutBpf:
  """`run_case(case, bpf=False)`: the specification and the interpreter
  only (f-agent checking a FirewallPolicy's own cases on a node)."""

  _SINGLE = (
    'name: one\n'
    'source_fw: |\n'
    '  @xdp(eth0)\n'
    '  drop if pkt.proto == tcp and pkt.dst_port == 25\n'
    '  default allow\n'
    'test_packet:\n'
    '  builder: tcp(dst_port=25)\n'
    'expected:\n'
    '  bpf_action: {action}\n')

  _SEQ = (
    'name: seq\n'
    'source_fw: |\n'
    '  @xdp(eth0)\n'
    '  default drop\n'
    'sequence:\n'
    '  - name: s\n'
    '    builder: tcp(dst_port=80)\n'
    '    expected: {{ bpf_action: {action} }}\n')

  def _case(self, tmp_path, text):
    from fwl import pkt
    path = tmp_path / "c.pkt"
    path.write_text(text)
    return pkt.load(path)

  def test_no_bpf_oracle_runs(self, tmp_path):
    for text in (self._SINGLE, self._SEQ):
      case = self._case(tmp_path, text.format(action="drop"))
      result = runner.run_case(case, bpf=False)
      assert [o.name for o in result.oracles] == ["spec", "interpreter"]
      assert result.passed

  def test_the_interpreter_still_decides(self, tmp_path):
    for text in (self._SINGLE, self._SEQ):
      case = self._case(tmp_path, text.format(action="allow"))
      assert not runner.run_case(case, bpf=False).passed

  def test_the_default_runs_all_three(self, tmp_path):
    case = self._case(tmp_path, self._SINGLE.format(action="drop"))
    names = [o.name for o in runner.run_case(case).oracles]
    assert names == ["spec", "interpreter", "bpf"]


class TestCompileErrorPattern:
  """`expected.compile_error_pattern`: a case refused for another reason
  than the one it names fails."""

  _CASE = (
    'name: refused\n'
    'source_fw: |\n'
    '  @xdp(eth0)\n'
    '  drop if pkt.proto == tcp and pkt.dst_port == 25\n'
    '  bogus\n'
    'test_packet:\n'
    '  builder: tcp(dst_port=25)\n'
    'expected:\n'
    '  compiles: false\n'
    '{pattern}')

  def _interp(self, tmp_path, pattern):
    from fwl import pkt
    path = tmp_path / "c.pkt"
    line = (f"  compile_error_pattern: {pattern!r}\n"
            if pattern is not None else "")
    path.write_text(self._CASE.format(pattern=line))
    result = runner.run_case(pkt.load(path), bpf=False)
    return next(o for o in result.oracles if o.name == "interpreter")

  def test_no_pattern_any_refusal_passes(self, tmp_path):
    assert self._interp(tmp_path, None).status == "pass"

  def test_a_matching_pattern_passes(self, tmp_path):
    assert self._interp(tmp_path, "unexpected `bogus`").status == "pass"

  def test_the_pattern_is_a_regex_searched_for(self, tmp_path):
    assert self._interp(tmp_path, "^[a-z].+").status == "pass"
    assert self._interp(tmp_path, "^$").status == "fail"

  def test_another_refusal_fails(self, tmp_path):
    o = self._interp(tmp_path, "pkt.cgroup in the Tier 2 body")
    assert o.status == "fail"
    assert "pkt.cgroup in the Tier 2 body" in o.detail

  def test_a_bad_regex_is_an_error(self, tmp_path):
    assert self._interp(tmp_path, "(unclosed").status == "error"

  def test_a_wrongly_refused_case_fails_the_run(self, tmp_path):
    from fwl import pkt
    path = tmp_path / "c.pkt"
    path.write_text(self._CASE.format(
      pattern="  compile_error_pattern: 'no such message'\n"))
    assert not runner.run_case(pkt.load(path), bpf=False).passed
