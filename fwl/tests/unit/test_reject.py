"""`reject`: a drop that tells the sender (FWL_V04_SPEC.md § Reject).

A TCP segment is answered with a RST, a UDP datagram with an ICMP port
unreachable, an echo request (and every other protocol) with
"communication administratively prohibited"; ICMPv6 for IPv6. The
answer is the refused frame rebuilt and sent back out of the port it
came in by. Nothing is answered that is not from one host to one
host, and no more than `reject_abi.RATE` packets a second.

These hold the grammar, the analyzer's refusal in tc blocks, what an
object without a `reject` looks like (as before), the model's rules
(`reject_abi.answer`), and plant the defects the `57_reject` corpus
exists to catch, in each oracle separately. The budget is tested with
the rate made small, in both oracles.
"""
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, emitter, interpreter, parser, pkt
from fwl import reject_abi, rulemeta
from fwl import runner as fwl_runner
from fwl.errors import FwlException

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "57_reject"
_CASES = sorted(_DIR.glob("*.pkt"))
_ANSWERED = [p for p in _CASES if p.stem.startswith("pass_")
             and "admits" not in p.stem]
_SILENT = [p for p in _CASES if p.stem.startswith("drop_")]

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

_RULES = """\
@xdp(eth0)
allow if pkt.proto == tcp and pkt.dst_port == 22
reject if pkt.proto == tcp and pkt.dst_port == 23
default reject
"""

def _analyze(src: str) -> ast.Program:
  return analyzer.analyze(parser.parse(src))

def _statuses(path) -> dict[str, str]:
  result = fwl_runner.run_case(pkt.load(path))
  return {o.name: o.status for o in result.oracles}

def _plant_c(monkeypatch, old: str, new: str) -> None:
  """Every object the runner emits, with `old` replaced by `new`."""
  real = emitter.emit

  def emit(*args, **kwargs):
    text = real(*args, **kwargs)
    assert old in text, f"nothing to plant in: {old!r}"
    return text.replace(old, new)
  monkeypatch.setattr(emitter, "emit", emit)

class TestTheLanguage:
  """`reject` is an action wherever `drop` is one."""

  def test_a_rule_a_default_and_a_statement(self):
    program = _analyze(_RULES)
    zp = program.programs[0]
    assert [r.action for r in zp.rules] == [ast.Action.ALLOW,
                                            ast.Action.REJECT]
    assert zp.default.action is ast.Action.REJECT
    tier2 = _analyze(
      "@xdp(eth0)\ndef gate(pkt):\n  if pkt.proto == udp:\n"
      "    reject\n  allow\n")
    body = tier2.programs[0].function.body
    assert body[0].body[0].action is ast.Action.REJECT

  def test_it_is_terminal(self):
    assert ast.Action.REJECT in ast.TERMINAL_ACTIONS
    with pytest.raises(FwlException) as exc:
      _analyze("@xdp(eth0)\ndef gate(pkt):\n  reject\n  allow\n")
    assert "unreachable" in exc.value.error.message
    assert "reject" in exc.value.error.message

  def test_a_name_that_begins_with_it_is_a_name(self):
    program = _analyze(
      "@xdp(eth0)\ncount rejected if pkt.proto == tcp\ndefault allow\n")
    assert program.programs[0].rules[0].counter_name == "rejected"

  def test_the_manifest_names_it(self):
    zp = _analyze(_RULES).programs[0]
    rules = rulemeta.zone_rules(zp)
    assert rules["rules"][1]["action"] == "reject"
    assert rules["rules"][1]["terminal"] is True
    assert rules["default"]["action"] == "reject"

  @pytest.mark.parametrize("hook", ["tc_ingress", "tc_egress"])
  @pytest.mark.parametrize("body", [
    "reject if pkt.proto == tcp\nallow\n",
    "allow if pkt.proto == tcp\ndefault reject\n",
    "def gate(pkt):\n  if pkt.proto == udp:\n    reject\n  allow\n",
  ])
  def test_a_tc_block_refuses_it_and_says_why(self, hook, body):
    with pytest.raises(FwlException) as exc:
      _analyze(f"endpoints pods\n\n@{hook}(pods)\n{body}")
    message = exc.value.error.message
    assert f"reject in @{hook}(pods)" in message
    assert "use `drop` here" in message

class TestTheObject:
  """What the emitter writes, and what it leaves as it was."""

  def test_an_object_without_a_reject_has_no_helper(self):
    c = emitter.emit(_analyze(
      "@xdp(eth0)\ndrop if pkt.proto == tcp\ndefault allow\n"))
    assert "fwl_reject(" not in c
    assert "fwl_reject_rl" not in c
    assert reject_abi.BODY_SUFFIX + "(" not in c
    # The word itself is there for every object: one #define.
    assert c.count("FWL_REJECT") == 1

  def test_a_rejecting_object_answers_in_its_entry_program(self):
    c = emitter.emit(_analyze(_RULES))
    assert f"#define FWL_REJECT_RATE {reject_abi.RATE}\n" in c
    assert f"#define FWL_REJECT {reject_abi.RETURN_VALUE}\n" in c
    assert c.count("static __noinline int fwl_reject(") == 1
    assert c.count("if (r == FWL_REJECT) r = fwl_reject(ctx);") == 1
    assert "int fwl_prog_rj(struct xdp_md *ctx) {" in c
    assert c.count("return FWL_REJECT;") == 2

  def test_the_count_and_the_record_come_before_the_answer(self):
    c = emitter.emit(_analyze(
      "zone wan = [wan0] { drop_events = on  stats = on }\n\n"
      "@xdp(wan)\nreject if pkt.proto == tcp\ndefault reject\n"))
    assert "return (fwl_drop_event(ctx, 0), FWL_REJECT);" in c
    assert ("return (fwl_drop_event(ctx, FWL_DROP_DEFAULT), FWL_REJECT);"
            in c)
    # body -> verdict count -> answer.
    assert "int r = fwl_prog_body(ctx);" in c
    assert "int r = fwl_prog_rj(ctx);" in c
    assert c.index("int fwl_prog_rj(") < c.index("int fwl_prog(")
    assert "else if (r == FWL_REJECT)\n    k = FWL_VERDICT_DROP;" in c

  def test_no_tc_object_is_changed_by_the_word(self):
    c = emitter.emit(_analyze(
      "endpoints pods { stats = on }\n\n@tc_ingress(pods)\n"
      "drop if pkt.proto == udp\nallow\n"))
    assert "fwl_reject(" not in c
    assert "fwl_reject_rl" not in c

class TestTheRules:
  """`reject_abi.answer`: what is answered, with what, and what not."""

  _TCP = {"ether_type": 0x0800, "proto": "tcp", "src_ip": "203.0.113.7",
          "dst_ip": "192.0.2.10", "src_port": 40000, "dst_port": 23,
          "syn": True}

  def test_a_syn_gets_rst_ack_and_an_ack_a_bare_rst(self):
    a = reject_abi.answer(self._TCP)
    assert a == {"src_ip": "192.0.2.10", "dst_ip": "203.0.113.7",
                 "ttl": 64, "src_port": 23, "dst_port": 40000,
                 "tcp_flags": "rst,ack"}
    b = reject_abi.answer({**self._TCP, "syn": False, "ack": True})
    assert b["tcp_flags"] == "rst"

  def test_a_rst_gets_nothing(self):
    assert reject_abi.answer({**self._TCP, "rst": True}) is None

  def test_udp_gets_port_unreachable_and_the_rest_prohibited(self):
    udp = reject_abi.answer({**self._TCP, "proto": "udp"})
    assert (udp["icmp_type"], udp["icmp_code"]) == (3, 3)
    assert udp["inner_dst_port"] == 23
    echo = reject_abi.answer({**self._TCP, "proto": "icmp",
                              "icmp_type": 8})
    assert (echo["icmp_type"], echo["icmp_code"]) == (3, 13)
    assert "inner_src_port" not in echo
    gre = reject_abi.answer({**self._TCP, "proto": 47})
    assert (gre["icmp_type"], gre["icmp_code"]) == (3, 13)

  @pytest.mark.parametrize("icmp_type", [0, 3, 5, 11, 12, 13])
  def test_only_an_echo_request_among_icmp(self, icmp_type):
    assert reject_abi.answer({**self._TCP, "proto": "icmp",
                              "icmp_type": icmp_type}) is None

  @pytest.mark.parametrize("field,address", [
    ("src_ip", "0.0.0.0"), ("src_ip", "0.1.2.3"), ("src_ip", "224.0.0.1"),
    ("src_ip", "255.255.255.255"), ("dst_ip", "224.0.0.251"),
    ("dst_ip", "239.1.1.1"), ("dst_ip", "255.255.255.255"),
    ("dst_ip", "240.0.0.1"),
  ])
  def test_nothing_to_or_from_what_is_no_host(self, field, address):
    assert reject_abi.answer({**self._TCP, field: address}) is None

  def test_a_fragment_or_a_header_with_options_gets_nothing(self):
    assert reject_abi.answer({**self._TCP, "frag_offset": 8}) is None
    assert reject_abi.answer({**self._TCP, "ihl": 6}) is None

  def test_ipv6(self):
    v6 = {"ether_type": 0x86DD, "proto": "udp",
          "src_ip6": "2001:db8:1::7", "dst_ip6": "2001:db8:2::10",
          "src_port": 40000, "dst_port": 161}
    a = reject_abi.answer(v6)
    assert (a["icmp6_type"], a["icmp6_code"]) == (1, 4)
    assert a["src_ip6"] == "2001:db8:2::10"
    assert a["inner_src_ip6"] == "2001:db8:1::7"
    echo = reject_abi.answer({**v6, "proto": "icmp6", "icmp6_type": 128})
    assert (echo["icmp6_type"], echo["icmp6_code"]) == (1, 1)
    for silent in (133, 134, 135, 136, 137, 1, 2, 3, 129, 143):
      assert reject_abi.answer(
        {**v6, "proto": "icmp6", "icmp6_type": silent}) is None
    assert reject_abi.answer({**v6, "dst_ip6": "ff02::1"}) is None
    assert reject_abi.answer({**v6, "src_ip6": "::"}) is None
    assert reject_abi.answer({**v6, "src_ip6": "ff02::2"}) is None
    tcp = reject_abi.answer({**v6, "proto": "tcp", "syn": True})
    assert tcp["tcp_flags"] == "rst,ack" and tcp["hop_limit"] == 64

class TestTheCorpus:
  """Every case, on every oracle; red when either is planted with a
  defect."""

  def test_there_are_cases_of_each_kind(self):
    assert len(_ANSWERED) >= 12
    assert len(_SILENT) >= 6

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_the_case_passes(self, path):
    statuses = _statuses(path)
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] in ("pass", "skip"), statuses

  @pytest.mark.parametrize("path", _ANSWERED, ids=lambda p: p.stem)
  def test_an_interpreter_whose_reject_is_a_drop_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(reject_abi, "answer", lambda packet: None)
    assert _statuses(path)["interpreter"] == "fail"

  @pytest.mark.parametrize("path", _SILENT, ids=lambda p: p.stem)
  def test_an_interpreter_that_answers_everything_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(reject_abi, "answer",
                        lambda packet: {"src_ip": "192.0.2.10"})
    assert _statuses(path)["interpreter"] == "fail"

  def test_an_interpreter_with_the_two_codes_swapped_goes_red(
      self, monkeypatch):
    monkeypatch.setattr(reject_abi, "ICMP_PORT", 13)
    monkeypatch.setattr(reject_abi, "ICMP_ADMIN", 3)
    for name in ("pass_a_udp_datagram_is_answered_with_port_unreachable",
                 "pass_an_echo_request_is_answered_as_prohibited"):
      assert _statuses(_DIR / f"{name}.pkt")["interpreter"] == "fail"

@_SKIP_NO_BPF
class TestADatapathWithTheDefect:
  """The emitted program planted with each defect goes red."""

  @pytest.mark.parametrize("path", _ANSWERED, ids=lambda p: p.stem)
  def test_one_whose_reject_is_a_drop(self, monkeypatch, path):
    _plant_c(monkeypatch, "if (r == FWL_REJECT) r = fwl_reject(ctx);",
             "if (r == FWL_REJECT) r = XDP_DROP;")
    assert _statuses(path)["bpf"] == "fail"

  def test_one_that_answers_a_rst(self, monkeypatch):
    _plant_c(monkeypatch, "if (t->rst) return XDP_DROP;", ";")
    assert _statuses(_DIR / "drop_a_rst_is_never_answered.pkt")[
      "bpf"] == "fail"

  def test_one_that_answers_an_error(self, monkeypatch):
    _plant_c(monkeypatch, "*type != 8) return XDP_DROP;", "0) return 1;")
    assert _statuses(_DIR / "drop_an_icmp_error_is_never_answered.pkt")[
      "bpf"] == "fail"

  def test_one_that_answers_neighbour_discovery(self, monkeypatch):
    _plant_c(monkeypatch, "*type != 128) return XDP_DROP;",
             "0) return 1;")
    assert _statuses(
      _DIR / "drop_v6_neighbour_discovery_is_never_answered.pkt")[
        "bpf"] == "fail"

  @pytest.mark.parametrize("name", [
    "drop_a_packet_to_a_group_is_never_answered",
    "drop_a_zero_source_is_never_answered",
  ])
  def test_one_that_answers_what_is_no_host(self, monkeypatch, name):
    _plant_c(monkeypatch, "return top == 0 || top >= 224;", "return 0;")
    assert _statuses(_DIR / f"{name}.pkt")["bpf"] == "fail"

  def test_one_that_answers_a_v6_group(self, monkeypatch):
    _plant_c(monkeypatch,
             "if (((__u8 *)&src)[0] == 0xFF || ((__u8 *)&dst)[0] == 0xFF)",
             "if (0)")
    assert _statuses(
      _DIR / "drop_v6_a_packet_to_a_group_is_never_answered.pkt")[
        "bpf"] == "fail"

  def test_one_with_the_two_codes_swapped(self, monkeypatch):
    _plant_c(monkeypatch, "__u8 code = 13;", "__u8 code = 3;")
    assert _statuses(
      _DIR / "pass_an_echo_request_is_answered_as_prohibited.pkt")[
        "bpf"] == "fail"

  def test_one_that_does_not_turn_the_addresses(self, monkeypatch):
    _plant_c(monkeypatch, "ip->saddr = dst;\n    ip->daddr = src;",
             "ip->saddr = src;\n    ip->daddr = dst;")
    assert _statuses(
      _DIR / "pass_a_tcp_syn_is_answered_with_a_rst.pkt")["bpf"] == "fail"

  def test_one_with_a_wrong_checksum(self, monkeypatch):
    # The runner checks every checksum of a frame a case asserts.
    _plant_c(monkeypatch, "t->check = fwl_reject_fold(sum);",
             "t->check = 0x1234;")
    assert _statuses(
      _DIR / "pass_a_tcp_syn_is_answered_with_a_rst.pkt")["bpf"] == "fail"

  def test_one_that_counts_the_answer_not_the_packet(self, monkeypatch):
    # The verdict counter is of the packet that arrived: 54 bytes of
    # SYN, which here would be the 54 of the RST too, so it is the UDP
    # case (42 bytes in, 70 out) that tells.
    real = emitter.emit

    def emit(*args, **kwargs):
      text = real(*args, **kwargs)
      return text.replace(
        "int r = fwl_prog_body(ctx);\n  fwl_verdict_count(ctx, r);",
        "int r = fwl_prog_body(ctx);\n"
        "  if (r == FWL_REJECT) r = fwl_reject(ctx);\n"
        "  if (r == XDP_TX) r = XDP_DROP;\n"
        "  fwl_verdict_count(ctx, r);")
    monkeypatch.setattr(emitter, "emit", emit)
    assert _statuses(
      _DIR / "pass_default_reject_is_recorded_as_the_default.pkt")[
        "bpf"] == "fail"

_UDP = 'udp(src_ip="203.0.113.{n}", dst_ip="192.0.2.10", ' \
    'src_port={n}, dst_port=53)'
_TCP = 'tcp(src_ip="203.0.113.9", dst_ip="192.0.2.10", ' \
    'src_port=3, dst_port=23, {flag}=true)'
# (what the step shows, its packet, the verdict, seconds before it).
_BUDGET_STEPS = [
  ("the first is answered", _UDP.format(n=7), "reject", 0),
  ("the second is answered", _UDP.format(n=8), "reject", 0),
  ("the third is dropped: the budget is spent, whoever asks",
   _TCP.format(flag="syn"), "drop", 0),
  ("a packet that is never answered spends nothing",
   _TCP.format(flag="rst"), "drop", 0),
  ("a second later there are answers again", _TCP.format(flag="syn"),
   "reject", 1.5),
  ("two of them", _UDP.format(n=7), "reject", 0),
  ("and no more", _UDP.format(n=7), "drop", 0),
]

def _budget_case() -> str:
  """A sequence that spends a budget of two answers, twice."""
  text = ('name: "past the second\'s answers a reject is a drop"\n'
          "source_fw: |\n  @xdp(eth0)\n  default reject\nsequence:\n")
  for name, builder, action, advance in _BUDGET_STEPS:
    text += f'  - name: "{name}"\n'
    if advance:
      text += f"    advance: {advance}\n"
    text += f"    builder: {builder}\n"
    text += f"    expected: {{bpf_action: {action}}}\n"
  return text

class TestTheBudget:
  """No more answers a second than the rate, in both oracles."""

  def test_the_rate_is_a_hundred(self):
    assert reject_abi.RATE == 100
    limiter = interpreter.RejectLimiter()
    assert sum(limiter.offer() for _ in range(150)) == 100
    limiter.advance(1.0)
    assert limiter.offer()

  def test_past_it_a_reject_is_a_drop(self, monkeypatch, tmp_path):
    monkeypatch.setattr(reject_abi, "RATE", 2)
    path = tmp_path / "seq_budget.pkt"
    path.write_text(_budget_case())
    statuses = _statuses(path)
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] in ("pass", "skip"), statuses

  def test_an_interpreter_without_a_budget_goes_red(self, monkeypatch,
                                                    tmp_path):
    monkeypatch.setattr(reject_abi, "RATE", 2)
    monkeypatch.setattr(interpreter.RejectLimiter, "offer",
                        lambda self: True)
    path = tmp_path / "seq_budget.pkt"
    path.write_text(_budget_case())
    assert _statuses(path)["interpreter"] == "fail"

  @_SKIP_NO_BPF
  def test_a_datapath_without_a_budget_goes_red(self, monkeypatch,
                                                tmp_path):
    monkeypatch.setattr(reject_abi, "RATE", 2)
    _plant_c(monkeypatch, "if (w->count >= FWL_REJECT_RATE) return 0;",
             ";")
    path = tmp_path / "seq_budget.pkt"
    path.write_text(_budget_case())
    assert _statuses(path)["bpf"] == "fail"
