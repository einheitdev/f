"""Drop events on an ordinary zone: `zone <name> = [...] { drop_events =
on | <rate> }`.

An XDP zone that asks records what its rules and its default drop, as
an endpoints zone's tc programs do, into the same ring, at the same
rate, with the same record (hook `xdp`). These tests hold the language,
the analyzer's refusals, the emitter (and that a zone without the
attribute emits exactly what it did), the `.pkt` loader and the
interpreter's model to that, and then plant the defects the
`54_zone_drop_events` corpus exists to catch and require it to go red.
"""
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, drop_abi, emitter, interpreter
from fwl import log_abi, parser, pkt
from fwl import runner as fwl_runner
from fwl.errors import FwlException

_DIR = (Path(__file__).resolve().parent.parent / "corpus"
        / "54_zone_drop_events")
_CASES = sorted(_DIR.glob("*.pkt"))

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")


def _analyze(src: str) -> ast.Program:
  return analyzer.analyze(parser.parse(src))


def _bundle(src: str) -> dict[str, str]:
  return emitter.emit_bundle(_analyze(src))


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


def _steps(path: Path) -> list[dict]:
  case = pkt.load(path)
  return [s.expected for s in case.sequence] if case.sequence else [
    case.expected]


def _events_expected(path: Path) -> bool:
  """Whether the case asserts at least one record (any step)."""
  if path.name.startswith("fail_"):
    return False
  return any(e.get("drop_events") for e in _steps(path))


def _suppression_expected(path: Path) -> bool:
  if not path.name.startswith("seq_"):
    return False
  return any(e.get("drop_stats", {}).get("suppressed")
             for e in _steps(path))


_RECORDING = [p for p in _CASES if _events_expected(p)]
_SUPPRESSING = [p for p in _CASES if _suppression_expected(p)]
_SILENT = [p for p in _CASES if not p.name.startswith("fail_")
           and not _events_expected(p)]

_POLICY = (
  "zone wan = [wan0] { drop_events = on }\n"
  "zone lan = [lan0]\n"
  "@xdp(wan)\n"
  "allow if pkt.proto == udp\n"
  "drop if pkt.proto == tcp and pkt.dst_port == 22\n"
  "default drop\n"
  "@xdp(lan)\n"
  "drop if pkt.proto == tcp and pkt.dst_port == 25\n"
  "redirect to wan\n"
)


class TestTheLanguage:
  """`zone <name> = [...] { drop_events = on | off | <rate> }`."""

  def test_a_zone_without_a_block_is_what_it_was(self):
    zone = parser.parse("zone wan = [wan0, wan1]\n@xdp(wan)\nallow\n").zones[0]
    assert zone.interfaces == ("wan0", "wan1")
    assert zone.drop_events == 0 and not zone.stats

  @pytest.mark.parametrize("value,want", [
    ("on", drop_abi.DEFAULT_RATE), ("off", 0), ("1", 1), ("250", 250),
    (str(drop_abi.MAX_RATE), drop_abi.MAX_RATE)])
  def test_on_off_and_a_rate(self, value, want):
    program = parser.parse(
      f"zone wan = [wan0] {{ drop_events = {value} }}\n@xdp(wan)\nallow\n")
    assert program.zones[0].drop_events == want
    assert program.zones[0].interfaces == ("wan0",)

  def test_an_empty_block_is_no_attribute(self):
    zone = parser.parse("zone wan = [wan0] { }\n@xdp(wan)\nallow\n").zones[0]
    assert zone.drop_events == 0 and not zone.stats

  @pytest.mark.parametrize("value", [
    "0", "loud", str(drop_abi.MAX_RATE + 1)])
  def test_anything_else_is_refused_naming_the_zone(self, value):
    with pytest.raises(FwlException,
                       match="zone 'wan': drop_events is on, off, or"):
      parser.parse(f"zone wan = [wan0] {{ drop_events = {value} }}\n"
                   "@xdp(wan)\nallow\n")

  def test_an_endpoints_refusal_still_names_endpoints(self):
    with pytest.raises(FwlException,
                       match="endpoints 'pods': drop_events is on, off"):
      parser.parse("endpoints pods { drop_events = 0 }\n"
                   "@tc_ingress(pods)\nallow\n")

  def test_an_unknown_attribute_is_refused_by_name(self):
    with pytest.raises(FwlException,
                       match="unknown attribute 'services'.*drop_events, "
                             "stats"):
      parser.parse("zone wan = [wan0] { services = t }\n@xdp(wan)\nallow\n")

  def test_a_repeat_is_refused(self):
    with pytest.raises(FwlException, match="repeats attribute 'stats'"):
      parser.parse("zone wan = [wan0] { stats = on stats = off }\n"
                   "@xdp(wan)\nallow\n")

  def test_the_block_does_not_swallow_the_next_declaration(self):
    program = parser.parse(
      "zone wan = [wan0] { drop_events = on }\nzone lan = [lan0]\n"
      "table t { kind = cidr4 max = 4 source = \"/x\" }\n"
      "@xdp(wan)\nallow\n")
    assert [z.name for z in program.zones] == ["wan", "lan"]
    assert program.zones[1].drop_events == 0
    assert [t.name for t in program.tables] == ["t"]


class TestTheAnalyzer:
  """Where a drop can be named, at one rate per bundle."""

  def test_a_tier2_block_is_refused(self):
    with pytest.raises(FwlException, match="Tier 2 @xdp block"):
      _analyze("zone wan = [wan0] { drop_events = on }\n"
               "@xdp(wan)\ndef p(pkt):\n    drop\n")

  def test_a_zone_with_no_block_is_refused(self):
    with pytest.raises(FwlException,
                       match="zone 'wan' has drop_events and no @xdp"):
      _analyze("zone wan = [wan0] { drop_events = on }\nzone lan = [lan0]\n"
               "@xdp(lan)\nredirect to wan\n")

  def test_two_rates_are_refused_and_one_rate_twice_is_not(self):
    two = ("zone wan = [wan0] {{ drop_events = {a} }}\n"
           "zone lan = [lan0] {{ drop_events = {b} }}\n"
           "@xdp(wan)\ndefault drop\n@xdp(lan)\ndefault drop\n")
    with pytest.raises(FwlException, match="different drop_events rates"):
      _analyze(two.format(a=10, b=20))
    _analyze(two.format(a=10, b=10))

  def test_the_rate_is_shared_with_the_endpoints_zones(self):
    src = ("zone wan = [wan0] {{ drop_events = {a} }}\n"
           "endpoints pods {{ drop_events = {b} }}\n"
           "@xdp(wan)\ndefault drop\n@tc_ingress(pods)\ndefault drop\n")
    with pytest.raises(FwlException, match="'wan' 10.*'pods' 20|"
                                           "'pods' 20.*'wan' 10"):
      _analyze(src.format(a=10, b=20))
    _analyze(src.format(a="on", b="on"))


class TestTheEmitter:
  """Only the zone's policy drops go through the helper, as XDP."""

  def test_every_policy_drop_returns_through_the_helper(self):
    src = _bundle(_POLICY)["wan.bpf.c"]
    assert "return fwl_drop_event(ctx, 1);" in src
    assert "return fwl_drop_event(ctx, FWL_DROP_DEFAULT);" in src
    body = src[src.index("int fwl_prog("):]
    assert body.count("fwl_drop_event(ctx") == 2
    assert "return XDP_DROP;" not in body

  def test_the_helper_is_an_xdp_programs(self):
    src = _bundle(_POLICY)["wan.bpf.c"]
    assert "static __noinline int fwl_drop_event(struct xdp_md *ctx" in src
    assert f"ev->hook = {drop_abi.HOOK_XDP};" in src
    assert "ev->ifindex = ctx->ingress_ifindex;" in src
    assert "__sk_buff" not in src
    assert f"ev->zone_id = 0x{log_abi.zone_id('wan'):08X}u;" in src
    assert (f"ev->policy_id = 0x{drop_abi.policy_id_of(_POLICY):08X}u;"
            in src)

  def test_it_reads_through_tags_and_headers_as_the_rules_do(self):
    """FWL_V04_SPEC.md § Parse-through, in an XDP and a tc helper."""
    xdp = _bundle(_POLICY)["wan.bpf.c"]
    helper = xdp[xdp.index("fwl_drop_submit("):xdp.index("fwl_drop_event(")]
    assert "__u64 fwl_l2 = fwl_l3_of(ctx);" in helper
    tc = _bundle("endpoints pods { drop_events = on }\n"
                 "@tc_ingress(pods)\ndefault drop\n")["pods.tc_ingress.bpf.c"]
    helper = tc[tc.index("fwl_drop_submit("):tc.index("fwl_drop_event(")]
    assert "__u64 fwl_l2 = fwl_l3_of(ctx);" in helper
    assert "fwl_ip6_chain(ctx, (__u32)((void *)ip6 - data))" in helper
    assert "ev->ifindex = ctx->ifindex;" in helper

  def test_only_the_asking_zones_object_changes(self):
    plain = _POLICY.replace(" { drop_events = on }", "")
    a, b = _bundle(plain), _bundle(_POLICY)
    assert a["lan.bpf.c"] == b["lan.bpf.c"]
    assert "fwl_drop" not in a["wan.bpf.c"]
    assert "fwl_drop" not in b["lan.bpf.c"]

  def test_without_the_attribute_nothing_is_emitted(self):
    plain = _POLICY.replace(" { drop_events = on }", "")
    off = _POLICY.replace("drop_events = on", "drop_events = off")
    empty = _POLICY.replace("drop_events = on", "")
    a = _bundle(plain)
    # The policy id is of the text, and no object without drop events
    # carries it: three texts, the same objects.
    assert a == _bundle(off) == _bundle(empty)
    for text in a.values():
      assert "fwl_drop" not in text and "FWL_DROP" not in text

  def test_the_maps_are_the_bundles_one_ring(self):
    both = ("zone wan = [wan0] { drop_events = on }\n"
            "endpoints pods { drop_events = on }\n"
            "@xdp(wan)\ndefault drop\n@tc_ingress(pods)\ndefault drop\n")
    files = _bundle(both)
    assert {"fwl_drop_events", "fwl_drop_rl", "fwl_drop_stats"} <= set(
      emitter.shared_pinned_map_names(files))
    for name in ("wan.bpf.c", "pods.tc_ingress.bpf.c"):
      block = files[name][:files[name].index("} fwl_drop_events SEC")]
      assert "LIBBPF_PIN_BY_NAME" in block[block.rindex("struct {"):]

  def test_a_nat_refusal_is_not_a_policy_drop(self):
    # A NAT rule's only drop is its refusal (no reply mapping could be
    # claimed), counted in fwl_nat_stats: it stays a plain drop.
    src = _bundle(
      "zone wan = [wan0] { drop_events = on }\n@xdp(wan)\n"
      "dnat to 10.0.0.9:8080 if pkt.proto == tcp and pkt.dst_port == 80\n"
      "drop if pkt.proto == tcp\ndefault allow\n")["wan.bpf.c"]
    body = src[src.index("int fwl_prog("):]
    assert body.count("< 0) return XDP_DROP;") == 1
    assert body.count("fwl_drop_event(ctx") == 1
    assert "return fwl_drop_event(ctx, 1);" in body

  def test_a_split_block_records_in_its_stages(self):
    src = _bundle(
      "zone wan = [wan0] { drop_events = on }\n@xdp(wan)\n"
      "drop if pkt.proto == udp\nchain b\n"
      "drop if pkt.proto == tcp\ndefault drop\n")["wan.bpf.c"]
    assert "fwl_stage_1" in src
    for rule in ("0", "1", "FWL_DROP_DEFAULT"):
      assert f"return fwl_drop_event(ctx, {rule});" in src

  def test_the_single_object_form_records_too(self):
    program = _analyze("zone wan = [wan0] { drop_events = 7 }\n"
                       "@xdp(wan)\ndefault drop\n")
    src = emitter.emit(program)
    assert "#define FWL_DROP_EVENTS_RATE 7ull" in src
    assert emitter.drop_events_rate(
      program.programs[0], program.endpoints, program.zones) == 7

  def test_an_undeclared_zone_records_nothing(self):
    # `@xdp(eth0)` with no zone declaration has nowhere to ask.
    program = _analyze("@xdp(eth0)\ndefault drop\n")
    assert emitter.drop_events_rate(
      program.programs[0], program.endpoints, program.zones) == 0
    assert "fwl_drop" not in emitter.emit(program)


class TestTheModel:
  """The interpreter's record of an XDP block's drop."""

  def test_the_record_names_the_xdp_hook_and_the_flags(self):
    program = _analyze(_POLICY)
    fields = {"src_ip": "203.0.113.7", "dst_ip": "192.0.2.10",
              "proto": "tcp", "src_port": 1, "dst_port": 22,
              "syn": True, "ack": True, "fin": False}
    ev = interpreter.build_drop_event(program, fields, 1)
    assert (ev.zone, ev.hook, ev.rule) == ("wan", "xdp", 1)
    assert ev.tcp_flags == "syn,ack"

  def test_a_packet_that_is_not_tcp_has_no_flags(self):
    program = _analyze(_POLICY)
    ev = interpreter.build_drop_event(
      program, {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2", "proto": "udp",
                "src_port": 1, "dst_port": 2, "syn": True}, 0)
    assert ev.tcp_flags == ""

  def test_the_rate_is_the_zones(self):
    program = _analyze(_POLICY)
    wan = ast.Program(programs=[program.programs[0]], zones=program.zones)
    lan = ast.Program(programs=[program.programs[1]], zones=program.zones)
    assert interpreter.drop_events_rate(wan) == drop_abi.DEFAULT_RATE
    assert interpreter.drop_events_rate(lan) == 0

  def test_evaluate_records_a_default_drop(self):
    program = _analyze("zone wan = [wan0] { drop_events = on }\n"
                       "@xdp(wan)\ndefault drop\n")
    res = interpreter.evaluate_full(program, {
      "src_ip": "203.0.113.7", "dst_ip": "192.0.2.10", "proto": "udp",
      "src_port": 5, "dst_port": 53})
    assert res.drop_stats == {"recorded": 1}
    assert res.drop_events[0].rule == "default"
    assert res.drop_events[0].hook == "xdp"


_TOPOLOGY = (
  "topology:\n  ingress: wan0\n  interfaces:\n"
  '    wan0: {mac: "02:00:00:00:0a:01", addr: "192.0.2.1/24"}\n'
  '    lan0: {mac: "02:00:00:00:01:01", addr: "10.0.1.1/24"}\n')


class TestTheLoader:
  """`drop_events` in a `.pkt` of an XDP case."""

  _HEAD = ("name: x\nsource_fw: |\n  zone wan = [wan0] { drop_events = on }\n"
           "  zone lan = [lan0]\n"
           "  @xdp(wan)\n  default drop\ningress_zone: wan\n"
           "test_packet:\n  builder: tcp()\nexpected:\n  bpf_action: drop\n")

  def _load(self, tmp_path, text):
    path = tmp_path / "case.pkt"
    path.write_text(text, encoding="utf-8")
    return pkt.load(path)

  def test_an_event_names_its_flags(self, tmp_path):
    with pytest.raises(ValueError, match="names every field.*tcp_flags"):
      self._load(tmp_path, self._HEAD + (
        "  drop_events:\n    - {zone: wan, hook: xdp, rule: default, "
        "family: 4, proto: tcp, src: a, dst: b, src_port: 1, "
        "dst_port: 2}\n"))

  def test_not_where_the_oracle_does_not_read_the_ring(self, tmp_path):
    text = self._HEAD.replace("test_packet:", _TOPOLOGY + "test_packet:")
    with pytest.raises(ValueError, match="read by the plain run"):
      self._load(tmp_path, text + "  drop_stats: {recorded: 1}\n")


class TestTheCorpusIsNotVacuous:
  """Plant the defect, require red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 28
    assert len(_RECORDING) >= 13
    assert len(_SUPPRESSING) >= 1
    assert len(_SILENT) >= 7

  def test_what_the_task_names_is_covered(self):
    stems = {p.stem for p in _CASES}
    for stem in ("pass_the_default_drop_is_recorded_as_default",
                 "pass_a_table_drop_is_recorded",
                 "seq_a_rate_limited_drop_is_recorded_when_it_fires",
                 "pass_an_ipv6_drop_records_both_addresses",
                 "pass_an_allowed_packet_records_nothing",
                 "pass_a_default_allow_records_nothing"):
      assert stem in stems

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  @pytest.mark.parametrize("path", _RECORDING, ids=lambda p: p.stem)
  def test_an_interpreter_that_records_nothing_goes_red(self, monkeypatch,
                                                        path):
    monkeypatch.setattr(interpreter, "drop_events_rate", lambda p: 0)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _RECORDING, ids=lambda p: p.stem)
  def test_an_object_that_records_nothing_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(emitter, "DROP_EVENT_RETURN", "return XDP_DROP;")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _SILENT, ids=lambda p: p.stem)
  def test_an_object_that_records_everything_goes_red(self, monkeypatch,
                                                      path):
    # The allow paths' half: an object that wrote a record for every
    # packet it saw, whatever the verdict, is red on every case that
    # asserts none.
    monkeypatch.setattr(
      emitter, "drop_events_rate",
      lambda zp, endpoints, zones=(): drop_abi.DEFAULT_RATE)
    monkeypatch.setattr(
      emitter, "_emit_parse_prelude",
      _recording_prelude(emitter._emit_parse_prelude))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _RECORDING, ids=lambda p: p.stem)
  def test_a_record_naming_the_next_rule_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(emitter, "DROP_EVENT_RETURN",
                        "return fwl_drop_event(ctx, {rule} + 1);")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["bpf"] == "fail", statuses

  @pytest.mark.parametrize("path", _RECORDING, ids=lambda p: p.stem)
  def test_a_model_naming_the_next_rule_goes_red(self, monkeypatch, path):
    real = interpreter.build_drop_event

    def shifted(program, packet, rule):
      bumped = 0 if rule == drop_abi.RULE_DEFAULT else rule + 1
      return real(program, packet, bumped)
    monkeypatch.setattr(interpreter, "build_drop_event", shifted)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _SUPPRESSING, ids=lambda p: p.stem)
  def test_a_model_without_the_budget_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(interpreter.DropLimiter, "offer", lambda self: True)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _SUPPRESSING, ids=lambda p: p.stem)
  def test_an_object_without_the_budget_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(drop_abi, "C_DECL_TEMPLATE",
                        drop_abi.C_DECL_TEMPLATE.replace(
                          "#define FWL_DROP_EVENTS_RATE {rate}ull",
                          "#define FWL_DROP_EVENTS_RATE 1000000ull"))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  def test_a_model_that_ignores_the_translation_goes_red(self, monkeypatch):
    # The frame at the drop is the frame a NAT rule above it left.
    monkeypatch.setattr(interpreter, "_frame_at_drop",
                        lambda frame, ctx: frame)
    path = _DIR / "pass_a_drop_below_a_dnat_records_the_translated_frame.pkt"
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("cut,paste,stem", [
    # The hook constant: an XDP drop named as a tc one.
    ("ev->hook = {hook};", "ev->hook = 1;",
     "pass_a_rule_drop_is_recorded"),
    # The flags read from the byte before them.
    ("ev->tcp_flags = l4[13];", "ev->tcp_flags = l4[12];",
     "pass_every_tcp_flag_is_recorded"),
    # No flags at all.
    ("ev->tcp_flags = l4[13];", "ev->tcp_flags = 0;",
     "pass_a_rule_drop_is_recorded"),
    # The ports read from the wrong offset.
    ("ev->src_port = ((__u16)l4[0] << 8) | l4[1];",
     "ev->src_port = ((__u16)l4[2] << 8) | l4[3];",
     "pass_a_rule_drop_is_recorded"),
    # IPv6 addresses cut to four bytes.
    ("__builtin_memcpy(ev->dst, &ip6->daddr, 16);",
     "__builtin_memcpy(ev->dst, &ip6->daddr, 4);",
     "pass_an_ipv6_drop_records_both_addresses"),
    # The window never reopens.
    ("w->start_ns = now;\n      w->count = 0;", "w->start_ns = now;",
     "seq_the_budget_suppresses_past_its_rate"),
    # A recorded drop counted as suppressed.
    ("slot = fwl_drop_submit(ctx, rule, now);",
     "fwl_drop_submit(ctx, rule, now);",
     "pass_the_default_drop_is_recorded_as_default"),
  ])
  def test_a_broken_helper_goes_red(self, monkeypatch, cut, paste, stem):
    assert drop_abi.HELPER_TEMPLATE.count(cut) == 1, cut
    monkeypatch.setattr(drop_abi, "HELPER_TEMPLATE",
                        drop_abi.HELPER_TEMPLATE.replace(cut, paste))
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem", [
    "pass_a_vlan_tagged_drop_is_recorded_with_its_addresses",
    "pass_a_drop_behind_two_tags_records_the_packet_behind_them"])
  def test_a_helper_blind_to_the_vlan_tag_goes_red(self, monkeypatch, stem):
    monkeypatch.setattr(drop_abi, "_L3", (
      "    __u16 l3_proto = eth->h_proto;\n"
      "    void *l3 = (void *)(eth + 1);\n"))
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_a_helper_blind_to_the_chain_goes_red(self, monkeypatch):
    """The record of a drop behind IPv6 extension headers reads where the
    chain walk ends (FWL_V04_SPEC.md § Parse-through)."""
    cut = "__u64 ch = fwl_ip6_chain(ctx, (__u32)((void *)ip6 - data));"
    assert drop_abi.HELPER_TEMPLATE.count(cut) == 1
    monkeypatch.setattr(drop_abi, "HELPER_TEMPLATE",
                        drop_abi.HELPER_TEMPLATE.replace(
                          cut, "__u64 ch = ((__u64)ip6->nexthdr << 16) | 40;"))
    path = (_DIR.parent / "42_drop_events" /
            "pass_an_ipv6_drop_behind_extension_headers_records_its_ports.pkt")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses


def _recording_prelude(real):
  """`_emit_parse_prelude` behind a record of every packet: what an
  object that recorded whatever the verdict would do."""
  def prelude(zp, **kwargs):
    return "  fwl_drop_event(ctx, 0);\n" + real(zp, **kwargs)
  return prelude
