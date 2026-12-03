"""Verdict provenance: the rule the interpreter says decided, held to BPF.

The interpreter reports, for every verdict, what decided it
(`EvalResult.rule` and `decided_by`): the terminal rule that matched,
the block's `default`, or a stage before the rules. `f explain` prints
that rule as the reason for a packet's fate, so it is a claim about the
datapath and has to be held to the datapath, for allows as much as for
drops.

The BPF object names a rule only when it drops with drop events on. So
every tc case of the corpus is turned into one where the deciding rule
drops: the rule the interpreter names is rewritten to `drop` (the
`default` to `default drop`) and the zone records drops. The rules
before it did not match the packet and still do not; the rule itself
did and still does. So the flipped object must drop the packet BY THAT
RULE, and its record must carry that rule's index -- which the
interpreter's answer and the BPF object's are then compared on, with
the case's own packet, tables and state.

An interpreter that names the wrong rule (off by one) and an object
that records the wrong one both go red; so does a flip that names the
wrong line, which is the check that the flip itself is meaningful.
"""
import dataclasses
import re
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, drop_abi, emitter, interpreter
from fwl import parser, pkt
from fwl import runner as fwl_runner
from fwl.errors import FwlException

_CORPUS = Path(__file__).resolve().parent.parent / "corpus"

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

# A rule's action at the start of its first line.
_ACTION_RE = re.compile(r"^(\s*)(allow|drop|redirect\s+to\s+\w+)\b")
_DEFAULT_RE = re.compile(r"^(\s*)default\s+(allow|drop)\b")


def _flip(case: pkt.PktCase, rule: int) -> str | None:
  """The case's source with `rule` of its block dropping and the zone
  recording drops, or None when the text cannot be flipped."""
  program = analyzer.analyze(parser.parse(case.source_fw))
  zp = next((p for p in program.programs
             if p.hook.kind == case.hook
             and (case.ingress_zone is None
                  or p.zone_name == case.ingress_zone)), None)
  if zp is None or zp.function is not None:
    return None
  lines = case.source_fw.split("\n")
  if rule == drop_abi.RULE_DEFAULT:
    at, pattern, repl = zp.default.span.line - 1, _DEFAULT_RE, \
      r"\1default drop"
  else:
    at, pattern, repl = zp.rules[rule].span.line - 1, _ACTION_RE, r"\1drop"
  new, n = pattern.subn(repl, lines[at], count=1)
  if n != 1:
    return None
  lines[at] = new
  text = "\n".join(lines)
  decl = re.compile(rf"^(\s*endpoints\s+{zp.zone_name})\b(\s*\{{)?", re.M)
  m = decl.search(text)
  if m is None:
    return None
  if "drop_events" not in text:
    if m.group(2):
      text = text[:m.end()] + " drop_events = on" + text[m.end():]
    else:
      text = text[:m.end(1)] + " { drop_events = on }" + text[m.end(1):]
  return text


def _candidates() -> list[Path]:
  """Single-packet tc cases a plain BPF run judges."""
  out = []
  for path in sorted(_CORPUS.glob("*/*.pkt")):
    if path.parent.name == "KNOWN_RED" or path.name.startswith("fail_"):
      continue
    try:
      case = pkt.load(path)
    except Exception:  # noqa: BLE001 - a loader refusal is not ours
      continue
    if case.sequence or case.hook not in ("tc_ingress", "tc_egress"):
      continue
    # The endpoint, tunnel and FIB oracles do not read the drop ring.
    if case.endpoints or case.topology or case.tunnel_key:
      continue
    if not case.expected.get("compiles", True):
      continue
    out.append(path)
  return out


_CANDIDATES = _candidates()


@dataclasses.dataclass
class Flipped:
  """A case whose deciding rule now drops, and the rule it must name."""
  path: Path
  rule: int
  case: pkt.PktCase


def _flipped(path: Path, shift: int = 0) -> Flipped | None:
  """The flipped case of `path`, expecting the interpreter's deciding
  rule (moved by `shift`, to plant a defect), or None when no rule or
  default decided it."""
  case = pkt.load(path)
  try:
    _, result = fwl_runner.interpret_case(case)
  except FwlException:
    return None
  if result.decided_by not in ("rule", "default"):
    return None
  rule = result.rule
  claimed = rule if rule == drop_abi.RULE_DEFAULT else rule + shift
  try:
    text = _flip(case, rule)
    if text is None:
      return None
    program = analyzer.analyze(parser.parse(text))
  except FwlException:
    # A zone that cannot record drops (Tier 2, a tunnel's).
    return None
  flipped = dataclasses.replace(case, source_fw=text)
  zp = fwl_runner._zone_program(program, case.ingress_zone, case.hook)
  res = interpreter.evaluate_full(
    zp, case.packet.fields, {},
    conntrack=interpreter.ConntrackTable(case.conntrack_seed),
    nat=fwl_runner._build_nat_state(case) or (
      interpreter.NatState() if fwl_runner._masq_zone(zp) else None),
    table_data=case.table_data or None,
    endpoint_ident=case.endpoint_ident,
    endpoint_addrs=case.endpoint_addrs,
    services=fwl_runner._service_state(case),
    carried_ident=case.carried_ident)
  if res.drop_rule is None or not res.drop_events:
    return None
  record = dataclasses.asdict(res.drop_events[0])
  record["rule"] = "default" if claimed == drop_abi.RULE_DEFAULT \
    else claimed
  flipped = dataclasses.replace(
    flipped, expected={"compiles": True, "bpf_action": "drop",
                       "drop_events": [record]})
  return Flipped(path, rule, flipped)


_FLIPPED = [f for f in (_flipped(p) for p in _CANDIDATES) if f is not None]


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


def _details(result) -> list:
  return [(o.name, o.status, o.detail) for o in result.oracles
          if o.status not in ("pass", "skip")]


class TestTheModelSaysWhatDecided:
  """`EvalResult.rule` and `decided_by`, unprivileged."""

  _SRC = (
    "endpoints pods { source_check = off }\n"
    "@tc_ingress(pods)\n"
    "count seen\n"
    "allow if pkt.proto == udp\n"
    "drop if pkt.proto == tcp and pkt.dst_port == 22\n"
    "default allow\n")

  def _run(self, fields, src=_SRC):
    program = analyzer.analyze(parser.parse(src))
    trace = []
    res = interpreter.evaluate_full(program, fields, trace=trace)
    return res, trace

  def test_an_allow_rule_is_named(self):
    res, _ = self._run({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
                        "proto": "udp", "src_port": 1, "dst_port": 2})
    assert (res.rule, res.decided_by) == (1, "rule")
    assert res.drop_rule is None

  def test_a_drop_rule_is_named_as_its_record_would(self):
    res, _ = self._run({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
                        "proto": "tcp", "src_port": 1, "dst_port": 22})
    assert (res.rule, res.decided_by, res.drop_rule) == (2, "rule", 2)

  def test_the_default_is_named(self):
    res, trace = self._run({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
                            "proto": "tcp", "src_port": 1, "dst_port": 80})
    assert (res.rule, res.decided_by) == (drop_abi.RULE_DEFAULT, "default")
    assert [(t["rule"], t["matched"]) for t in trace
            if t["kind"] == "rule"] == [(0, True), (1, False), (2, False)]

  def test_a_block_without_a_default_falls_through(self):
    res, _ = self._run(
      {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "proto": "tcp",
       "src_port": 1, "dst_port": 80},
      self._SRC.replace("default allow\n", ""))
    assert (res.rule, res.decided_by) == (None, "fallthrough")

  def test_the_trace_names_the_entry_that_admitted(self):
    src = ("table ipcache {\n kind = cidr4\n value = ident\n max = 8\n"
           " source = \"/x/ipcache.txt\"\n writable = true\n}\n"
           "table pol {\n kind = policy\n max = 8\n"
           " source = \"/x/pol.txt\"\n writable = true\n}\n"
           "endpoints pods\n@tc_egress(pods)\n"
           "allow if (pkt.endpoint, ident(pkt.src_ip, ipcache)) in pol\n"
           "default drop\n")
    program = analyzer.analyze(parser.parse(src))
    trace = []
    res = interpreter.evaluate_full(
      program, {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
                "proto": "tcp", "src_port": 1, "dst_port": 80},
      table_data={"ipcache": ["10.0.0.1/32=300"],
                  "pol": ["400/300/tcp/64-127"]},
      endpoint_ident=400, trace=trace)
    assert (res.rule, res.decided_by) == (0, "rule")
    pairs = [t for t in trace if t["kind"] == "pair"]
    assert pairs == [{"kind": "pair", "rule": 0, "table": "pol",
                      "local": 400, "peer": 300, "proto": 6, "port": 80,
                      "entry": "400/300/tcp/64-127"}]
    idents = [(t["read"], t["ident"]) for t in trace if t["kind"] == "ident"]
    assert idents == [("pkt.endpoint", 400), ("pkt.src_ip", 300)]

  def test_tracing_changes_nothing(self):
    fields = {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "proto": "tcp",
              "src_port": 1, "dst_port": 22}
    program = analyzer.analyze(parser.parse(self._SRC))
    a = interpreter.evaluate_full(program, fields)
    b = interpreter.evaluate_full(program, fields, trace=[])
    assert a == b


class TestTheFlip:
  """The construction the BPF comparison rests on."""

  def test_there_are_enough_cases(self):
    # Every tc group of the corpus contributes; allows and drops both.
    assert len(_FLIPPED) >= 150, len(_FLIPPED)
    rules = {f.rule for f in _FLIPPED}
    assert drop_abi.RULE_DEFAULT in rules and len(rules) >= 4
    allowed = [f for f in _FLIPPED
               if pkt.load(f.path).expected.get("bpf_action") != "drop"]
    assert len(allowed) >= 50, len(allowed)

  @pytest.mark.parametrize("flip", _FLIPPED[:40],
                           ids=lambda f: f"{f.path.parent.name}/"
                           f"{f.path.stem}")
  def test_the_interpreter_names_the_same_rule_after_the_flip(self, flip):
    result = fwl_runner.run_case(flip.case)
    assert _statuses(result)["interpreter"] == "pass", _details(result)


@_SKIP_NO_BPF
class TestTheDatapathAgrees:
  """Spec, interpreter and BPF on the rule that decided."""

  @pytest.mark.parametrize("flip", _FLIPPED,
                           ids=lambda f: f"{f.path.parent.name}/"
                           f"{f.path.stem}")
  def test_the_object_names_the_rule_the_interpreter_named(self, flip):
    result = fwl_runner.run_case(flip.case)
    assert result.passed, _details(result)
    assert _statuses(result)["bpf"] == "pass", _statuses(result)


@_SKIP_NO_BPF
class TestTheComparisonIsNotVacuous:
  """Plant the defect, require red."""

  _SAMPLE = [f for f in _FLIPPED if f.rule != drop_abi.RULE_DEFAULT][:12]

  @pytest.mark.parametrize("flip", _SAMPLE, ids=lambda f: f.path.stem)
  def test_an_interpreter_naming_the_next_rule_goes_red(self, flip):
    shifted = _flipped(flip.path, shift=1)
    result = fwl_runner.run_case(shifted.case)
    statuses = _statuses(result)
    assert statuses["bpf"] == "fail", statuses
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("flip", _SAMPLE, ids=lambda f: f.path.stem)
  def test_an_object_naming_the_next_rule_goes_red(self, monkeypatch, flip):
    monkeypatch.setattr(emitter, "DROP_EVENT_RETURN",
                        "return fwl_drop_event(ctx, {rule} + 1);")
    statuses = _statuses(fwl_runner.run_case(flip.case))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  def test_a_flip_of_the_wrong_rule_goes_red(self):
    # The flip is what makes the object speak: flip a neighbour of the
    # rule that admitted the packet instead, and the object admits it
    # still -- the comparison sees that it was not that rule.
    reds = tried = 0
    admitted = [f for f in _FLIPPED if f.rule != drop_abi.RULE_DEFAULT
                and pkt.load(f.path).expected.get("bpf_action") != "drop"]
    for flip in admitted:
      if tried >= 8:
        break
      case = pkt.load(flip.path)
      program = analyzer.analyze(parser.parse(case.source_fw))
      zp = fwl_runner._zone_program(program, case.ingress_zone, case.hook)
      other = flip.rule - 1 if flip.rule else flip.rule + 1
      if other >= len(zp.rules):
        continue
      text = _flip(case, other)
      if text is None:
        continue
      wrong = dataclasses.replace(flip.case, source_fw=text)
      tried += 1
      if _statuses(fwl_runner.run_case(wrong))["bpf"] == "fail":
        reds += 1
    assert tried >= 3 and reds == tried, (reds, tried)


def test_the_ast_rule_spans_are_lines_of_the_source():
  # The flip edits the line a rule's span names; a span off by one
  # would edit the wrong rule and the comparison would be about it.
  src = ("endpoints pods\n\n@tc_egress(pods)\n"
         "allow if pkt.proto == udp\n"
         "drop if pkt.proto == tcp\n"
         "default allow\n")
  zp = analyzer.analyze(parser.parse(src)).programs[0]
  lines = src.split("\n")
  assert lines[zp.rules[0].span.line - 1].startswith("allow")
  assert lines[zp.rules[1].span.line - 1].startswith("drop")
  assert lines[zp.default.span.line - 1].startswith("default")
  assert isinstance(zp.rules[0].action, ast.Action)
