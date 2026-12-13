"""Drop events: `endpoints <zone> { drop_events = on | <rate> }`.

A zone that asks records each packet its rules or its default drop
into the bundle's `fwl_drop_events` ring, at most a rate a second, and
counts what it recorded, suppressed and lost. These tests hold the
language, the analyzer's refusals, the emitter (and that a zone without
the attribute emits exactly what it did), the record's ABI on both
sides, the `.pkt` loader and the interpreter's model to that, and then
plant the defects the `42_drop_events` corpus exists to catch and
require it to go red.
"""
import hashlib
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, drop_abi, emitter, interpreter
from fwl import log_abi, parser, pkt
from fwl import runner as fwl_runner
from fwl.errors import FwlException

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "42_drop_events"
_CASES = sorted(_DIR.glob("*.pkt"))

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")


def _analyze(src: str) -> ast.Program:
  return analyzer.analyze(parser.parse(src))


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


def _events_expected(path: Path) -> bool:
  """Whether the case asserts at least one record (any step)."""
  if path.name.startswith("fail_"):
    return False
  case = pkt.load(path)
  steps = [s.expected for s in case.sequence] if case.sequence else [
    case.expected]
  return any(e.get("drop_events") for e in steps)


def _suppression_expected(path: Path) -> bool:
  if not path.name.startswith("seq_"):
    return False
  return any(s.expected.get("drop_stats", {}).get("suppressed")
             for s in pkt.load(path).sequence)


_RECORDING = [p for p in _CASES if _events_expected(p)]
_SUPPRESSING = [p for p in _CASES if _suppression_expected(p)]

_POLICY = (
  "endpoints pods { drop_events = on source_check = off }\n"
  "@tc_ingress(pods)\n"
  "allow if pkt.proto == udp\n"
  "drop if pkt.proto == tcp and pkt.dst_port == 22\n"
  "default drop\n"
  "@tc_egress(pods)\n"
  "allow if pkt.proto == tcp and pkt.dst_port == 80\n"
  "default allow\n"
)


def _bundle(src: str) -> dict[str, str]:
  return emitter.emit_bundle(_analyze(src))


class TestTheLanguage:
  """`drop_events = on | off | <rate>`."""

  def test_it_is_off_by_default(self):
    program = parser.parse("endpoints pods\n@tc_ingress(pods)\nallow\n")
    assert program.endpoints[0].drop_events == 0

  @pytest.mark.parametrize("value,want", [
    ("on", drop_abi.DEFAULT_RATE), ("off", 0), ("1", 1), ("250", 250),
    (str(drop_abi.MAX_RATE), drop_abi.MAX_RATE)])
  def test_on_off_and_a_rate(self, value, want):
    program = parser.parse(
      f"endpoints pods {{ drop_events = {value} }}\n"
      "@tc_ingress(pods)\nallow\n")
    assert program.endpoints[0].drop_events == want

  @pytest.mark.parametrize("value", [
    "0", "loud", str(drop_abi.MAX_RATE + 1)])
  def test_anything_else_is_refused_by_name(self, value):
    with pytest.raises(FwlException, match="drop_events is on, off, or"):
      parser.parse(f"endpoints pods {{ drop_events = {value} }}\n"
                   "@tc_ingress(pods)\nallow\n")

  def test_a_number_is_no_other_attributes_value(self):
    with pytest.raises(FwlException, match="on or off, not '3'"):
      parser.parse("endpoints pods { source_check = 3 }\n"
                   "@tc_ingress(pods)\nallow\n")

  def test_the_unknown_attribute_message_names_it(self):
    with pytest.raises(FwlException, match="drop_events, dsr, services"):
      parser.parse("endpoints pods { drops = on }\n"
                   "@tc_ingress(pods)\nallow\n")


class TestTheAnalyzer:
  """Where a drop can be named, at one rate per bundle."""

  def test_a_tier2_block_is_refused(self):
    with pytest.raises(FwlException, match="Tier 2"):
      _analyze("endpoints pods { drop_events = on source_check = off }\n"
               "@tc_ingress(pods)\ndef p(pkt):\n    drop\n")

  def test_a_tunnel_zone_is_refused(self):
    with pytest.raises(FwlException, match="tunnel zone"):
      _analyze("table nodes {\n  kind = cidr4\n  value = ipv4\n"
               "  max = 8\n  source = \"/x\"\n  writable = true\n}\n"
               "endpoints overlay { tunnel = nodes drop_events = on }\n"
               "@tc_ingress(overlay)\nallow\n")

  def test_two_rates_are_refused_and_one_rate_twice_is_not(self):
    two = ("endpoints a {{ drop_events = {} source_check = off }}\n"
           "endpoints b {{ drop_events = {} source_check = off }}\n"
           "@tc_ingress(a)\nallow\n@tc_ingress(b)\nallow\n")
    with pytest.raises(FwlException, match="'a' 10, 'b' 20"):
      _analyze(two.format(10, 20))
    _analyze(two.format(10, 10))


class TestTheEmitter:
  """Only the zone's policy drops go through the helper."""

  def test_every_policy_drop_returns_through_the_helper(self):
    src = _bundle(_POLICY)["pods.tc_ingress.bpf.c"]
    assert "return fwl_drop_event(ctx, 1);" in src
    assert "return fwl_drop_event(ctx, FWL_DROP_DEFAULT);" in src
    body = src[src.index("int fwl_tc_ingress("):]
    # The rule's drop and the default's, and no plain drop left there.
    assert body.count("fwl_drop_event(ctx") == 2
    assert "return TC_ACT_SHOT;" not in body

  def test_each_hook_names_itself(self):
    b = _bundle(_POLICY)
    assert "ev->hook = 1;" in b["pods.tc_ingress.bpf.c"]
    assert "ev->hook = 2;" in b["pods.tc_egress.bpf.c"]
    # The egress block drops nothing: the helper is there, unused.
    egress = b["pods.tc_egress.bpf.c"]
    assert egress[egress.index("int fwl_tc_egress("):].count(
      "fwl_drop_event(ctx") == 0

  def test_the_record_carries_the_zone_id(self):
    src = _bundle(_POLICY)["pods.tc_ingress.bpf.c"]
    assert f"ev->zone_id = 0x{log_abi.zone_id('pods'):08X}u;" in src

  def test_the_maps_are_pinned_and_classified(self):
    src = _bundle(_POLICY)["pods.tc_ingress.bpf.c"]
    for name in ("fwl_drop_events", "fwl_drop_rl", "fwl_drop_stats"):
      block = src[:src.index(f"}} {name} SEC")]
      assert "LIBBPF_PIN_BY_NAME" in block[block.rindex("struct {"):]
    assert {"fwl_drop_events", "fwl_drop_rl", "fwl_drop_stats"} <= set(
      emitter.shared_pinned_map_names(_bundle(_POLICY)))

  def test_the_rate_is_compiled_in(self):
    src = _bundle(_POLICY.replace("= on", "= 7"))["pods.tc_ingress.bpf.c"]
    assert "#define FWL_DROP_EVENTS_RATE 7ull" in src

  def test_without_the_attribute_nothing_is_emitted(self):
    plain = _POLICY.replace("drop_events = on ", "")
    off = _POLICY.replace("drop_events = on", "drop_events = off")
    a, b = _bundle(plain), _bundle(off)
    assert a == b
    for text in a.values():
      assert "fwl_drop" not in text and "FWL_DROP" not in text

  def test_a_split_block_records_in_its_stages(self):
    src = _bundle(
      "endpoints pods { drop_events = on source_check = off }\n"
      "@tc_ingress(pods)\ndrop if pkt.proto == udp\nchain b\n"
      "drop if pkt.proto == tcp\ndefault drop\n")["pods.tc_ingress.bpf.c"]
    assert "fwl_stage_1" in src
    assert "return fwl_drop_event(ctx, 0);" in src
    assert "return fwl_drop_event(ctx, 1);" in src
    assert "return fwl_drop_event(ctx, FWL_DROP_DEFAULT);" in src

  def test_the_xdp_output_is_untouched(self):
    src = ("zone lan = [e0]\n@xdp(lan)\ndrop if pkt.proto == tcp\n"
           "default drop\n")
    assert "fwl_drop" not in "".join(_bundle(src).values())


class TestTheAbi:
  """The C the datapath writes and the format consumers unpack."""

  def test_the_format_is_the_declared_size(self):
    assert struct.calcsize(drop_abi.FORMAT) == drop_abi.SIZE == 72

  def test_c_layout_matches_the_format(self):
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if cc is None:
      pytest.skip("no C compiler available")
    body = re.search(r"struct fwl_drop_event \{(.*?)\n\};",
                     drop_abi.c_decl(1), re.S).group(1)
    fields = re.findall(
      r"^\s*(?:__u8|__u16|__u32|__u64)\s+(\w+)(?:\[\d+\])?;", body, re.M)
    named = [f for f in fields if not f.startswith("pad")]
    offsets, cursor = [], 0
    for count, char in re.findall(r"(\d*)([A-Za-z])", drop_abi.FORMAT):
      n = int(count or 1)
      if char == "s":
        offsets.append(cursor)
        cursor += n
      elif char == "x":
        cursor += n
      else:
        for _ in range(n):
          offsets.append(cursor)
          cursor += struct.calcsize(char)
    assert len(named) == len(offsets)
    asserts = "\n".join(
      f'_Static_assert(offsetof(struct fwl_drop_event, {f}) == {o}, "{f}");'
      for f, o in zip(named, offsets))
    source = (
      "#include <stddef.h>\ntypedef unsigned char __u8;\n"
      "typedef unsigned short __u16;\ntypedef unsigned int __u32;\n"
      "typedef unsigned long long __u64;\n"
      f"struct fwl_drop_event {{{body}\n}};\n{asserts}\n"
      f"_Static_assert(sizeof(struct fwl_drop_event) == {drop_abi.SIZE},"
      ' "size");\n')
    with tempfile.TemporaryDirectory() as tmp:
      path = Path(tmp) / "abi.c"
      path.write_text(source, encoding="utf-8")
      result = subprocess.run(
        [cc, "-c", "-o", str(Path(tmp) / "abi.o"), str(path)],
        capture_output=True)
    assert result.returncode == 0, result.stderr.decode()

  def _record(self, **over):
    fields = dict(magic=drop_abi.MAGIC, version=drop_abi.VERSION,
                  size=drop_abi.SIZE, ts=5, zid=0x1234, rule=3, ifindex=9,
                  hook=2, family=4, proto=6, flags=0x12, sport=40000,
                  dport=22,
                  src=bytes([10, 0, 0, 1]) + bytes(12),
                  dst=bytes([10, 0, 0, 2]) + bytes(12), pid=0xABCD1234)
    fields.update(over)
    return struct.pack(drop_abi.FORMAT, *fields.values())

  def test_a_record_decodes(self):
    ev = drop_abi.decode(self._record())
    assert ev == {"timestamp_ns": 5, "zone_id": 0x1234, "rule_index": 3,
                  "ifindex": 9, "hook": 2, "family": 4, "proto": 6,
                  "src_port": 40000, "dst_port": 22, "src": "10.0.0.1",
                  "dst": "10.0.0.2", "policy_id": 0xABCD1234,
                  "tcp_flags": 0x12}

  def test_an_l7_record_carries_its_name(self):
    """f-l7's records (hook 4) come with the name after the record."""
    raw = bytearray(self._record())
    raw[28] = drop_abi.HOOK_L7
    ev = drop_abi.decode(bytes(raw) + bytes([5]) + b"a.bad")
    assert ev["hook"] == drop_abi.HOOK_L7 and ev["name"] == "a.bad"
    assert drop_abi.decode(bytes(raw))["name"] == ""
    with pytest.raises(drop_abi.DropAbiError):
      drop_abi.decode(bytes(raw) + bytes([9]) + b"short")
    assert "name" not in drop_abi.decode(self._record())

  def test_a_version_1_record_has_no_policy_id(self):
    # Version 1 wrote zeros where version 2 writes the policy id; a
    # reader must not take whatever is there for one.
    ev = drop_abi.decode(self._record(version=1))
    assert ev["policy_id"] == 0 and ev["rule_index"] == 3

  @pytest.mark.parametrize("version", [1, 2])
  def test_an_older_record_has_no_tcp_flags(self, version):
    # Versions 1 and 2 padded the byte version 3 keeps the flags in:
    # whatever is there is not the flags, and None is not "no flag set".
    ev = drop_abi.decode(self._record(version=version))
    assert ev["tcp_flags"] is None and ev["dst_port"] == 22
    assert drop_abi.decode(self._record(flags=0))["tcp_flags"] == 0

  @pytest.mark.parametrize("flags,names", [
    (0, ""), (None, ""), (0x02, "syn"), (0x12, "syn,ack"),
    (0x14, "rst,ack"), (0xFF, "fin,syn,rst,psh,ack,urg,ece,cwr")])
  def test_the_flags_are_named_in_header_order(self, flags, names):
    assert drop_abi.tcp_flag_names(flags) == names

  def test_the_hooks_are_the_policys_words(self):
    assert drop_abi.HOOKS == {
      ast.HOOK_TC_INGRESS: 1, ast.HOOK_TC_EGRESS: 2, ast.HOOK_XDP: 3}

  def test_the_policy_id_is_the_manifest_digest_cut_to_32_bits(self):
    text = "endpoints pods\n"
    digest = hashlib.sha256(text.encode()).hexdigest()
    assert drop_abi.policy_id_of(text) == int(digest[:8], 16)
    assert drop_abi.policy_id(digest) == drop_abi.policy_id_of(text)
    assert drop_abi.policy_id("") == 0
    program = parser.parse(_POLICY)
    assert program.source_sha256 == hashlib.sha256(
      _POLICY.encode()).hexdigest()

  def test_the_object_stamps_its_policy_id(self):
    files = _bundle(_POLICY)
    want = f"ev->policy_id = 0x{drop_abi.policy_id_of(_POLICY):08X}u;"
    stamped = [n for n, c in files.items() if want in c]
    assert len(stamped) == 2, sorted(files)

  def test_an_ipv6_record_decodes(self):
    src = bytes.fromhex("fd000010024400000000000000000010")
    ev = drop_abi.decode(self._record(family=6, src=src, dst=src))
    assert ev["src"] == "fd00:10:244::10"

  @pytest.mark.parametrize("over,match", [
    ({"magic": 1}, "magic"), ({"version": 4}, "version"),
    ({"size": 40}, "declares 40 bytes")])
  def test_a_foreign_header_is_refused(self, over, match):
    with pytest.raises(drop_abi.DropAbiError, match=match):
      drop_abi.decode(self._record(**over))

  def test_a_short_record_is_refused(self):
    with pytest.raises(drop_abi.DropAbiError, match="needs 72"):
      drop_abi.decode(self._record()[:40])


class TestTheModel:
  """The interpreter's record and the node's budget."""

  def test_the_budget_opens_fills_and_reopens(self):
    lim = interpreter.DropLimiter(2)
    assert [lim.offer() for _ in range(3)] == [True, True, False]
    lim.advance(0.999)
    assert not lim.offer()
    lim.advance(0.001)
    assert lim.offer()

  @pytest.mark.parametrize("fields,want", [
    ({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "proto": "tcp",
      "src_port": 1, "dst_port": 2}, (4, "tcp", "10.0.0.1", 1, 2)),
    ({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "proto": "icmp",
      "src_port": 1}, (4, "icmp", "10.0.0.1", 0, 0)),
    ({"src_ip6": "fd00:0::1", "dst_ip6": "fd00::2", "proto": "udp",
      "src_port": 3, "dst_port": 4}, (6, "udp", "fd00::1", 3, 4)),
    ({"ether_type": 0x88b5}, (0, "0", "", 0, 0)),
  ])
  def test_the_record_is_what_the_frame_says(self, fields, want):
    program = _analyze(_POLICY).programs[0]
    ev = interpreter.build_drop_event(program, fields, 5)
    assert (ev.family, ev.proto, ev.src, ev.src_port, ev.dst_port) == want
    assert (ev.zone, ev.hook, ev.rule) == ("pods", "tc_ingress", 5)
    ev = interpreter.build_drop_event(program, fields,
                                      drop_abi.RULE_DEFAULT)
    assert ev.rule == "default"


class TestTheLoader:
  """`drop_events` and `drop_stats` in a `.pkt`."""

  _HEAD = ("name: x\nsource_fw: |\n  endpoints pods { drop_events = on }\n"
           "  @tc_egress(pods)\n  default drop\nhook: tc_egress\n"
           "test_packet:\n  builder: tcp()\nexpected:\n  bpf_action: drop\n")

  def _load(self, tmp_path, text):
    path = tmp_path / "case.pkt"
    path.write_text(text)
    return pkt.load(path)

  @pytest.mark.parametrize("extra,match", [
    ("  drop_events: [{zone: pods}]\n", "names every field"),
    ("  drop_events: {}\n", "is a list"),
    ("  drop_stats: {dropped: 1}\n", "recorded, suppressed, lost"),
  ])
  def test_refusals(self, tmp_path, extra, match):
    with pytest.raises(ValueError, match=match):
      self._load(tmp_path, self._HEAD + extra)

  def test_not_where_the_oracle_does_not_read_the_ring(self, tmp_path):
    eps = ('endpoints:\n  - ifname: vfe\n    addr: "10.244.0.10"\n'
           '    mac: "02:00:00:00:01:02"\n'
           '    host_mac: "02:00:00:00:01:01"\n    ident: 1234\n')
    with pytest.raises(ValueError, match="read by the plain run"):
      self._load(tmp_path, self._HEAD + "  drop_stats: {}\n" + eps)


class TestTheCorpusIsNotVacuous:
  """Plant the defect, require red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 25
    assert len(_RECORDING) >= 14
    assert len(_SUPPRESSING) >= 2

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
  @pytest.mark.parametrize("path", _RECORDING, ids=lambda p: p.stem)
  def test_a_record_naming_the_next_rule_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(emitter, "DROP_EVENT_RETURN",
                        "return fwl_drop_event(ctx, {rule} + 1);")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["bpf"] == "fail", statuses

  @pytest.mark.parametrize("path", _RECORDING, ids=lambda p: p.stem)
  def test_a_model_naming_the_next_rule_goes_red(self, monkeypatch, path):
    # The interpreter's half of the rule id: a model off by one is red
    # on every recording case, as the object off by one is.
    real = interpreter.build_drop_event

    def shifted(program, packet, rule):
      bumped = rule if rule == drop_abi.RULE_DEFAULT else rule + 1
      if rule == drop_abi.RULE_DEFAULT:
        bumped = 0
      return real(program, packet, bumped)
    monkeypatch.setattr(interpreter, "build_drop_event", shifted)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _RECORDING, ids=lambda p: p.stem)
  def test_a_record_of_another_policy_goes_red(self, monkeypatch, path):
    # A record whose policy id is not its compilation's cannot be
    # resolved to the rule it names; the oracle refuses it.
    monkeypatch.setattr(drop_abi, "HELPER_TEMPLATE",
                        drop_abi.HELPER_TEMPLATE.replace(
                          "ev->policy_id = 0x{policy_id:08X}u;",
                          "ev->policy_id = 0x{policy_id:08X}u ^ 1u;"))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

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

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("cut,paste,stem", [
    # The hook constant: an egress drop named as ingress.
    ("ev->hook = {hook};", "ev->hook = 1;",
     "pass_an_egress_drop_names_the_egress_hook"),
    # The ports read from the wrong offset.
    ("ev->src_port = ((__u16)l4[0] << 8) | l4[1];",
     "ev->src_port = ((__u16)l4[2] << 8) | l4[3];",
     "pass_a_rule_drop_is_recorded"),
    # IPv6 addresses cut to four bytes.
    ("__builtin_memcpy(ev->src, &ip6->saddr, 16);",
     "__builtin_memcpy(ev->src, &ip6->saddr, 4);",
     "pass_an_ipv6_drop_records_both_addresses"),
    # The window never reopens.
    ("w->start_ns = now;\n      w->count = 0;", "w->start_ns = now;",
     "seq_the_budget_suppresses_past_its_rate"),
    # A recorded drop counted as suppressed.
    ("slot = fwl_drop_submit(ctx, rule, now);",
     "fwl_drop_submit(ctx, rule, now);",
     "pass_a_rule_drop_is_recorded"),
  ])
  def test_a_broken_helper_goes_red(self, monkeypatch, cut, paste, stem):
    assert drop_abi.HELPER_TEMPLATE.count(cut) == 1, cut
    monkeypatch.setattr(drop_abi, "HELPER_TEMPLATE",
                        drop_abi.HELPER_TEMPLATE.replace(cut, paste))
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses
