"""Flow records: `endpoints <zone> { flow_records = on | <rate> }`.

A zone that asks records each flow its rules or its default admit as
the flow opens -- the packet whose admission makes its conntrack entry
-- into the bundle's `fwl_flow_events` ring, of the flows a 1-in-N
hash of the tuple keeps, at most a rate a second, and counts what it
recorded, suppressed, lost and left out. These tests hold the
language, the analyzer's refusals, the emitter (and that a zone without
the attribute emits exactly what it did), the record's ABI on both
sides, the sample's hash in both languages, the `.pkt` loader and the
interpreter's model to that, and then plant the defects the
`50_flow_records` corpus exists to catch and require it to go red.
"""
import ipaddress
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, drop_abi, emitter, flow_abi
from fwl import interpreter, log_abi, parser, pkt
from fwl import runner as fwl_runner
from fwl.errors import FwlException

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "50_flow_records"
_CASES = sorted(_DIR.glob("*.pkt"))

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")


def _analyze(src: str) -> ast.Program:
  return analyzer.analyze(parser.parse(src))


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


def _steps(path: Path) -> list[dict]:
  case = pkt.load(path)
  return [s.expected for s in case.sequence] if case.sequence else [
    case.expected]


def _records_expected(path: Path) -> bool:
  """Whether the case asserts at least one record (any step)."""
  if path.name.startswith("fail_"):
    return False
  return any(e.get("flow_records") for e in _steps(path))


def _stat_expected(path: Path, slot: str) -> bool:
  if path.name.startswith("fail_"):
    return False
  return any(e.get("flow_stats", {}).get(slot) for e in _steps(path))


def _service_expected(path: Path) -> bool:
  if path.name.startswith("fail_"):
    return False
  return any(r.get("service") for e in _steps(path)
             for r in e.get("flow_records", ()))


_RECORDING = [p for p in _CASES if _records_expected(p)]
_SUPPRESSING = [p for p in _CASES if _stat_expected(p, "suppressed")]
_UNSAMPLED = [p for p in _CASES if _stat_expected(p, "unsampled")]
_SERVICE = [p for p in _CASES if _service_expected(p)]
# Cases where a packet of a known flow must record nothing.
_QUIET = [_DIR / f"{n}.pkt" for n in (
  "pass_an_established_flow_records_nothing",
  "pass_a_reply_of_a_tracked_flow_records_nothing",
  "seq_the_first_packet_records_and_the_rest_do_not",
  "seq_a_flow_admitted_at_the_sender_is_established_at_the_receiver")]

_POLICY = (
  "endpoints pods { flow_records = on source_check = off }\n"
  "@tc_ingress(pods)\n"
  "allow if conntrack(pkt).state in [established, related]\n"
  "drop if pkt.proto == tcp and pkt.dst_port == 22\n"
  "allow if pkt.proto == udp\n"
  "default allow\n"
  "@tc_egress(pods)\n"
  "allow if conntrack(pkt).state in [established, related]\n"
  "default allow\n"
)


def _bundle(src: str) -> dict[str, str]:
  return emitter.emit_bundle(_analyze(src))


class TestTheLanguage:
  """`flow_records = on | off | <rate>` and `flow_sample = <N>`."""

  def test_it_is_off_by_default(self):
    e = parser.parse("endpoints pods\n@tc_ingress(pods)\nallow\n").endpoints[0]
    assert (e.flow_records, e.flow_sample) == (0, 1)

  @pytest.mark.parametrize("value,want", [
    ("on", flow_abi.DEFAULT_RATE), ("off", 0), ("1", 1), ("250", 250),
    (str(flow_abi.MAX_RATE), flow_abi.MAX_RATE)])
  def test_on_off_and_a_rate(self, value, want):
    program = parser.parse(
      f"endpoints pods {{ flow_records = {value} }}\n"
      "@tc_ingress(pods)\nallow\n")
    assert program.endpoints[0].flow_records == want

  @pytest.mark.parametrize("value", [
    "0", "loud", str(flow_abi.MAX_RATE + 1)])
  def test_anything_else_is_refused_by_name(self, value):
    with pytest.raises(FwlException, match="flow_records is on, off, or"):
      parser.parse(f"endpoints pods {{ flow_records = {value} }}\n"
                   "@tc_ingress(pods)\nallow\n")

  @pytest.mark.parametrize("value", ["0", "on", "half",
                                     str(flow_abi.MAX_SAMPLE + 1)])
  def test_a_sample_is_a_number_from_one(self, value):
    with pytest.raises(FwlException, match="flow_sample is one flow in N"):
      parser.parse(f"endpoints pods {{ flow_sample = {value} }}\n"
                   "@tc_ingress(pods)\nallow\n")

  def test_the_unknown_attribute_message_names_them(self):
    with pytest.raises(FwlException, match="flow_records and flow_sample"):
      parser.parse("endpoints pods { flows = on }\n"
                   "@tc_ingress(pods)\nallow\n")


class TestTheAnalyzer:
  """Where a flow opens and its rule can be named, at one rate and one
  sample per bundle."""

  def test_a_block_that_tracks_no_flow_is_refused(self):
    with pytest.raises(FwlException, match="reads conntrack"):
      _analyze("endpoints pods { flow_records = on source_check = off }\n"
               "@tc_ingress(pods)\nallow\n")

  def test_one_tracking_block_is_enough(self):
    _analyze("endpoints pods { flow_records = on source_check = off }\n"
             "@tc_ingress(pods)\nallow\n@tc_egress(pods)\n"
             "allow if conntrack(pkt).state == established\nallow\n")

  def test_a_tier2_block_is_refused(self):
    with pytest.raises(FwlException, match="Tier 2"):
      _analyze("endpoints pods { flow_records = on source_check = off }\n"
               "@tc_ingress(pods)\ndef p(pkt):\n    allow\n")

  def test_a_sample_without_records_is_refused(self):
    with pytest.raises(FwlException, match="no flow_records"):
      _analyze("endpoints pods { flow_sample = 8 source_check = off }\n"
               "@tc_ingress(pods)\nallow\n")

  def test_two_rates_or_samples_are_refused_and_one_twice_is_not(self):
    two = ("endpoints a {{ flow_records = {} flow_sample = {} "
           "source_check = off }}\n"
           "endpoints b {{ flow_records = {} flow_sample = {} "
           "source_check = off }}\n"
           "@tc_ingress(a)\nallow if conntrack(pkt).state == new\nallow\n"
           "@tc_ingress(b)\nallow if conntrack(pkt).state == new\nallow\n")
    with pytest.raises(FwlException, match="'a' 10 1/1, 'b' 20 1/1"):
      _analyze(two.format(10, 1, 20, 1))
    with pytest.raises(FwlException, match="rates or samples"):
      _analyze(two.format(10, 2, 10, 3))
    _analyze(two.format(10, 4, 10, 4))


class TestTheEmitter:
  """Only the conntrack insert of an admitted new flow reports it."""

  def test_every_admitting_insert_reports_its_rule(self):
    src = _bundle(_POLICY)["pods.tc_ingress.bpf.c"]
    body = src[src.index("int fwl_tc_ingress("):]
    for rule in ("0", "2", "FWL_FLOW_DEFAULT"):
      assert (f"BPF_NOEXIST) == 0 && fwl_flow_sampled(ctx)) "
              f"fwl_flow_event(ctx, {rule});" in body), rule
    # The drop rule admits nothing and opens nothing.
    assert "fwl_flow_event(ctx, 1)" not in body
    # No insert is left that does not report.
    assert body.count("BPF_NOEXIST);") == 0

  def test_each_hook_names_itself(self):
    b = _bundle(_POLICY)
    assert "ev->hook = 1;" in b["pods.tc_ingress.bpf.c"]
    assert "ev->hook = 2;" in b["pods.tc_egress.bpf.c"]

  def test_the_record_carries_the_zone_and_policy_id(self):
    src = _bundle(_POLICY)["pods.tc_ingress.bpf.c"]
    assert f"ev->zone_id = 0x{log_abi.zone_id('pods'):08X}u;" in src
    want = f"ev->policy_id = 0x{drop_abi.policy_id_of(_POLICY):08X}u;"
    assert want in src

  def test_the_maps_are_pinned_and_classified(self):
    files = _bundle(_POLICY)
    src = files["pods.tc_ingress.bpf.c"]
    for name in ("fwl_flow_events", "fwl_flow_rl", "fwl_flow_stats"):
      block = src[:src.index(f"}} {name} SEC")]
      assert "LIBBPF_PIN_BY_NAME" in block[block.rindex("struct {"):]
    assert {"fwl_flow_events", "fwl_flow_rl", "fwl_flow_stats"} <= set(
      emitter.shared_pinned_map_names(files))

  def test_the_rate_and_the_sample_are_compiled_in(self):
    src = _bundle(_POLICY.replace("= on", "= 7 flow_sample = 3"))[
      "pods.tc_ingress.bpf.c"]
    assert "#define FWL_FLOW_RECORDS_RATE 7ull" in src
    assert "#define FWL_FLOW_SAMPLE 3u" in src

  def test_the_service_lookup_is_there_only_with_services(self):
    plain = _bundle(_POLICY)["pods.tc_ingress.bpf.c"]
    assert "fwl_flow_key" not in plain and "fwl_svc_rev" not in plain
    src = (_DIR / "pass_a_flow_to_a_service_names_the_frontend.pkt")
    case = pkt.load(src)
    files = emitter.emit_bundle(_analyze(case.source_fw))
    c = files["pods.tc_ingress.bpf.c"]
    assert "bpf_map_lookup_elem(&fwl_svc_rev, rk)" in c
    assert "fwl_svc6_rev" not in c
    # The key slot is per object, never pinned.
    block = c[:c.index("} fwl_flow_key SEC")]
    assert "LIBBPF_PIN_BY_NAME" not in block[block.rindex("struct {"):]

  def test_without_the_attribute_nothing_is_emitted(self):
    plain = _POLICY.replace("flow_records = on ", "")
    off = _POLICY.replace("flow_records = on", "flow_records = off")
    a, b = _bundle(plain), _bundle(off)
    assert a == b
    for text in a.values():
      assert "fwl_flow_e" not in text and "FWL_FLOW" not in text

  def test_drop_events_beside_flow_records(self):
    src = _bundle(_POLICY.replace("flow_records = on",
                                  "flow_records = on drop_events = on"))[
      "pods.tc_ingress.bpf.c"]
    assert "return fwl_drop_event(ctx, 1);" in src
    assert "fwl_flow_event(ctx, 2);" in src

  def test_a_split_block_records_in_its_stages(self):
    src = _bundle(
      "endpoints pods { flow_records = on source_check = off }\n"
      "@tc_ingress(pods)\n"
      "allow if conntrack(pkt).state == established\n"
      "allow if pkt.proto == udp\nchain b\n"
      "allow if pkt.proto == tcp\ndefault allow\n")["pods.tc_ingress.bpf.c"]
    assert "fwl_stage_1" in src
    for rule in ("1", "2", "FWL_FLOW_DEFAULT"):
      assert f"fwl_flow_event(ctx, {rule});" in src, rule


class TestTheAbi:
  """The C the datapath writes and the format consumers unpack."""

  def test_the_format_is_the_declared_size(self):
    assert struct.calcsize(flow_abi.FORMAT) == flow_abi.SIZE == 96

  def test_c_layout_matches_the_format(self):
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if cc is None:
      pytest.skip("no C compiler available")
    body = re.search(r"struct fwl_flow_event \{(.*?)\n\};",
                     flow_abi.c_decl(1), re.S).group(1)
    fields = re.findall(
      r"^\s*(?:__u8|__u16|__u32|__u64)\s+(\w+)(?:\[\d+\])?;", body, re.M)
    offsets, cursor = [], 0
    for count, char in re.findall(r"(\d*)([A-Za-z])", flow_abi.FORMAT):
      n = int(count or 1)
      if char == "s":
        offsets.append(cursor)
        cursor += n
      else:
        for _ in range(n):
          offsets.append(cursor)
          cursor += struct.calcsize(char)
    assert len(fields) == len(offsets)
    asserts = "\n".join(
      f'_Static_assert(offsetof(struct fwl_flow_event, {f}) == {o}, "{f}");'
      for f, o in zip(fields, offsets))
    source = (
      "#include <stddef.h>\ntypedef unsigned char __u8;\n"
      "typedef unsigned short __u16;\ntypedef unsigned int __u32;\n"
      "typedef unsigned long long __u64;\n"
      f"struct fwl_flow_event {{{body}\n}};\n{asserts}\n"
      f"_Static_assert(sizeof(struct fwl_flow_event) == {flow_abi.SIZE},"
      ' "size");\n')
    with tempfile.TemporaryDirectory() as tmp:
      path = Path(tmp) / "abi.c"
      path.write_text(source, encoding="utf-8")
      result = subprocess.run(
        [cc, "-c", "-o", str(Path(tmp) / "abi.o"), str(path)],
        capture_output=True)
    assert result.returncode == 0, result.stderr.decode()

  def _record(self, **over):
    fields = dict(magic=flow_abi.MAGIC, version=flow_abi.VERSION,
                  size=flow_abi.SIZE, ts=5, zid=0x1234, rule=3, ifindex=9,
                  hook=1, family=4, proto=6, flags=0, sport=40000,
                  dport=8080, src=bytes([10, 0, 0, 1]) + bytes(12),
                  dst=bytes([10, 0, 0, 2]) + bytes(12),
                  svc=bytes([10, 96, 0, 10]) + bytes(12), svc_port=80,
                  pad=0, pid=0xABCD1234, pad2=0)
    fields.update(over)
    return struct.pack(flow_abi.FORMAT, *fields.values())

  def test_a_record_decodes(self):
    ev = flow_abi.decode(self._record())
    assert ev == {"timestamp_ns": 5, "zone_id": 0x1234, "rule_index": 3,
                  "ifindex": 9, "hook": 1, "family": 4, "proto": 6,
                  "src_port": 40000, "dst_port": 8080, "src": "10.0.0.1",
                  "dst": "10.0.0.2", "service": "",
                  "policy_id": 0xABCD1234}

  def test_the_service_is_read_only_when_flagged(self):
    ev = flow_abi.decode(self._record(flags=flow_abi.FLAG_SERVICE))
    assert ev["service"] == "10.96.0.10:80"
    svc6 = bytes.fromhex("fd00001000960000000000000000000a")
    ev = flow_abi.decode(self._record(
      family=6, flags=flow_abi.FLAG_SERVICE, svc=svc6))
    assert ev["service"] == "[fd00:10:96::a]:80"

  @pytest.mark.parametrize("over,match", [
    ({"magic": 1}, "magic"), ({"version": 2}, "version"),
    ({"size": 40}, "declares 40 bytes")])
  def test_a_foreign_header_is_refused(self, over, match):
    with pytest.raises(flow_abi.FlowAbiError, match=match):
      flow_abi.decode(self._record(**over))

  def test_a_short_record_is_refused(self):
    with pytest.raises(flow_abi.FlowAbiError, match="needs 96"):
      flow_abi.decode(self._record()[:40])

  def test_a_drop_record_is_not_a_flow_record(self):
    drop = struct.pack(drop_abi.FORMAT, drop_abi.MAGIC, drop_abi.VERSION,
                       drop_abi.SIZE, 0, 0, 0, 0, 1, 4, 6, 0, 0, 0,
                       bytes(16), bytes(16), 0) + bytes(24)
    with pytest.raises(flow_abi.FlowAbiError, match="magic"):
      flow_abi.decode(drop)


class TestTheSample:
  """The hash a sample keeps a flow by, in Python and in C."""

  def test_one_in_one_keeps_everything(self):
    assert flow_abi.sampled(1, 4, "10.0.0.1", "10.0.0.2", 1, 2, 6)

  def test_it_spreads(self):
    kept = sum(flow_abi.sampled(8, 4, "10.244.0.10", "10.244.1.20", p, 80,
                                6) for p in range(40000, 48000))
    assert 800 < kept < 1200

  def test_both_ends_of_a_flow_see_the_same_tuple(self):
    # The sample is of the tuple as the frame carries it, which is the
    # same at the sender's and the receiver's node.
    a = flow_abi.sample_hash(4, "10.244.0.10", "10.244.1.20", 40000, 80, 6)
    b = flow_abi.sample_hash(4, "10.244.0.10", "10.244.1.20", 40000, 80, 6)
    c = flow_abi.sample_hash(4, "10.244.1.20", "10.244.0.10", 80, 40000, 6)
    assert a == b != c

  def test_the_c_hash_is_the_python_hash(self):
    # The helper's mix, compiled for the host, over the words the
    # helper loads (each four bytes of the frame as one load, the
    # ports' word as ntohl gives it), against flow_abi.sample_hash.
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if cc is None:
      pytest.skip("no C compiler available")
    helper = flow_abi.HELPER_TEMPLATE
    fmix = re.search(r"static __always_inline __u32 fwl_flow_fmix.*?\n\}\}\n",
                     helper, re.S).group(0)
    cases = [
      (4, "10.244.0.10", "10.244.1.20", 40000, 80, 6),
      (4, "10.244.0.10", "10.96.0.10", 53000, 53, 17),
      (4, "10.244.0.10", "10.244.1.20", 0, 0, 1),
      (6, "fd00:10:244::10", "fd00:10:244:1::20", 40002, 8443, 6),
    ]
    rows = []
    for family, s, d, sp, dp, proto in cases:
      raw = ipaddress.ip_address(s).packed + ipaddress.ip_address(d).packed
      arr = ",".join(str(b) for b in raw)
      rows.append(f"{{ {family}, {len(raw)}, {{{arr}}}, {sp}, {dp}, "
                  f"{proto} }}")
    src = (
      "#include <stdio.h>\ntypedef unsigned char __u8;\n"
      "typedef unsigned short __u16;\ntypedef unsigned int __u32;\n"
      "#define __always_inline inline\n"
      f"#define FWL_FLOW_SEED 0x{flow_abi.SEED:08X}u\n"
      + fmix.replace("{{", "{").replace("}}", "}")
      + "#include <string.h>\n"
      "static __u32 fwl_flow_word(const __u8 *p) {\n"
      "  __u32 w;\n  memcpy(&w, p, 4);\n  return w;\n}\n"
      + "struct c { int fam; int n; __u8 a[32]; __u32 sp, dp, pr; };\n"
      f"static struct c cs[] = {{ {', '.join(rows)} }};\n"
      "int main(void) {\n"
      "  for (unsigned i = 0; i < sizeof(cs) / sizeof(cs[0]); i++) {\n"
      "    __u32 h = FWL_FLOW_SEED;\n"
      "    for (int j = 0; j < cs[i].n; j += 4)\n"
      "      h = fwl_flow_fmix(h ^ fwl_flow_word(cs[i].a + j));\n"
      "    h = fwl_flow_fmix(h ^ ((cs[i].sp << 16) | cs[i].dp));\n"
      "    h = fwl_flow_fmix(h ^ cs[i].pr);\n"
      "    printf(\"%u\\n\", h);\n"
      "  }\n  return 0;\n}\n")
    with tempfile.TemporaryDirectory() as tmp:
      path = Path(tmp) / "h.c"
      path.write_text(src, encoding="utf-8")
      exe = Path(tmp) / "h"
      subprocess.run([cc, "-O1", "-o", str(exe), str(path)], check=True)
      out = subprocess.run([str(exe)], capture_output=True, text=True,
                           check=True).stdout.split()
    assert [int(x) for x in out] == [
      flow_abi.sample_hash(*c) for c in cases]


class TestTheModel:
  """The interpreter's record, the sample and the node's budget."""

  def test_the_budget_opens_fills_and_reopens(self):
    lim = interpreter.FlowLimiter(2)
    rec = interpreter.FlowRecord("pods", "tc_ingress", 0, 4, "tcp",
                                 "10.0.0.1", "10.0.0.2", 1, 2, "")
    assert [lim.offer(rec) for _ in range(3)] == [
      "recorded", "recorded", "suppressed"]
    lim.advance(0.999)
    assert lim.offer(rec) == "suppressed"
    lim.advance(0.001)
    assert lim.offer(rec) == "recorded"

  def test_the_sample_comes_first_and_spends_nothing(self):
    lim = interpreter.FlowLimiter(1, 4)
    out = [lim.offer(interpreter.FlowRecord(
      "pods", "tc_ingress", 0, 4, "tcp", "10.244.0.10", "10.244.1.20", p,
      80, "")) for p in (40000, 40001, 40005, 40010)]
    assert out == ["unsampled", "unsampled", "recorded", "suppressed"]

  def test_create_says_whether_it_made_the_entry(self):
    ct = interpreter.ConntrackTable()
    syn = {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "proto": "tcp",
           "src_port": 1, "dst_port": 2, "syn": True}
    assert ct.create(syn) is True
    assert ct.create(syn) is False
    assert ct.create({"ether_type": 0x88b5}) is False


class TestTheLoader:
  """`flow_records` and `flow_stats` in a `.pkt`."""

  _HEAD = ("name: x\nsource_fw: |\n"
           "  endpoints pods { flow_records = on }\n"
           "  @tc_egress(pods)\n"
           "  allow if conntrack(pkt).state == established\n"
           "  default allow\nhook: tc_egress\n"
           "test_packet:\n  builder: tcp()\nexpected:\n  bpf_action: allow\n")

  def _load(self, tmp_path, text):
    path = tmp_path / "case.pkt"
    path.write_text(text)
    return pkt.load(path)

  @pytest.mark.parametrize("extra,match", [
    ("  flow_records: [{zone: pods}]\n", "names every field"),
    ("  flow_records: {}\n", "is a list"),
    ("  flow_stats: {dropped: 1}\n", "recorded, suppressed, lost"),
  ])
  def test_refusals(self, tmp_path, extra, match):
    with pytest.raises(ValueError, match=match):
      self._load(tmp_path, self._HEAD + extra)

  def test_not_where_the_oracle_does_not_read_the_ring(self, tmp_path):
    eps = ('endpoints:\n  - ifname: vfe\n    addr: "10.244.0.10"\n'
           '    mac: "02:00:00:00:01:02"\n'
           '    host_mac: "02:00:00:00:01:01"\n    ident: 1234\n')
    with pytest.raises(ValueError, match="plain tc run"):
      self._load(tmp_path, self._HEAD + "  flow_stats: {}\n" + eps)


class TestTheCorpusIsNotVacuous:
  """Plant the defect, require red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 35
    assert len(_RECORDING) >= 15
    assert len(_SUPPRESSING) >= 2
    assert len(_UNSAMPLED) >= 2
    assert len(_SERVICE) >= 3

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  @pytest.mark.parametrize("path", _RECORDING, ids=lambda p: p.stem)
  def test_an_interpreter_that_records_nothing_goes_red(self, monkeypatch,
                                                        path):
    monkeypatch.setattr(interpreter, "flow_records_rate", lambda p: 0)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _RECORDING, ids=lambda p: p.stem)
  def test_an_object_that_records_nothing_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(emitter, "FLOW_EVENT_CALL", "{insert};")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _QUIET, ids=lambda p: p.stem)
  def test_an_object_recording_every_packet_goes_red(self, monkeypatch,
                                                     path):
    # Recording at the admission instead of at the insert: every
    # established packet would be a record, which is the cost the
    # design exists to avoid.
    real = emitter._record_flows

    def every(text, rule):
      name = "FWL_FLOW_DEFAULT" if rule is None else str(rule)
      text = real(text, rule)
      return text.replace("return TC_ACT_OK;",
                          f"{{ fwl_flow_event(ctx, {name}); "
                          "return TC_ACT_OK; }").replace(
        "return XDP_PASS;",
        f"{{ fwl_flow_event(ctx, {name}); return XDP_PASS; }}")
    monkeypatch.setattr(emitter, "_record_flows", every)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["bpf"] == "fail", statuses

  @pytest.mark.parametrize("path", _QUIET, ids=lambda p: p.stem)
  def test_a_model_recording_every_admission_goes_red(self, monkeypatch,
                                                      path):
    # A model that records at every admission, not at the insert.
    real_full = interpreter.evaluate_full

    def every(program, packet, *a, **kw):
      res = real_full(program, packet, *a, **kw)
      if (res.flow_rule is None and res.action == interpreter.XdpAction.PASS
          and interpreter.flow_records_rate(program)):
        res.flow_records = [interpreter.build_flow_record(
          program, packet, res.rule if res.rule is not None else 0)]
        res.flow_stats = {"recorded": 1}
      return res
    monkeypatch.setattr(interpreter, "evaluate_full", every)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _RECORDING, ids=lambda p: p.stem)
  def test_a_record_naming_the_next_rule_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(emitter, "FLOW_EVENT_CALL",
                        "if ({insert} == 0 && fwl_flow_sampled(ctx)) "
                        "fwl_flow_event(ctx, {rule} + 1);")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["bpf"] == "fail", statuses

  @pytest.mark.parametrize("path", _RECORDING, ids=lambda p: p.stem)
  def test_a_model_naming_the_next_rule_goes_red(self, monkeypatch, path):
    real = interpreter.build_flow_record

    def shifted(program, packet, rule, services=None):
      bumped = 0 if rule == flow_abi.RULE_DEFAULT else rule + 1
      return real(program, packet, bumped, services)
    monkeypatch.setattr(interpreter, "build_flow_record", shifted)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _RECORDING, ids=lambda p: p.stem)
  def test_a_record_of_another_policy_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(flow_abi, "HELPER_TEMPLATE",
                        flow_abi.HELPER_TEMPLATE.replace(
                          "ev->policy_id = 0x{policy_id:08X}u;",
                          "ev->policy_id = 0x{policy_id:08X}u ^ 1u;"))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @pytest.mark.parametrize("path", _SUPPRESSING, ids=lambda p: p.stem)
  def test_a_model_without_the_budget_goes_red(self, monkeypatch, path):
    real = interpreter.FlowLimiter.offer

    def unbounded(self, record):
      slot = real(self, record)
      return "recorded" if slot == "suppressed" else slot
    monkeypatch.setattr(interpreter.FlowLimiter, "offer", unbounded)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _SUPPRESSING, ids=lambda p: p.stem)
  def test_an_object_without_the_budget_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(flow_abi, "C_DECL_TEMPLATE",
                        flow_abi.C_DECL_TEMPLATE.replace(
                          "#define FWL_FLOW_RECORDS_RATE {rate}ull",
                          "#define FWL_FLOW_RECORDS_RATE 1000000ull"))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @pytest.mark.parametrize("path", _UNSAMPLED, ids=lambda p: p.stem)
  def test_a_model_without_the_sample_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(flow_abi, "sampled", lambda n, *a: True)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _UNSAMPLED, ids=lambda p: p.stem)
  def test_an_object_without_the_sample_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(flow_abi, "HELPER_TEMPLATE",
                        flow_abi.HELPER_TEMPLATE.replace(
                          "if (h % FWL_FLOW_SAMPLE == 0) return 1;",
                          "return 1;"))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", [
    _DIR / "seq_the_sample_comes_before_the_budget.pkt"],
    ids=lambda p: p.stem)
  def test_an_object_hashing_another_word_goes_red(self, monkeypatch, path):
    # The ports' word in network order: the C and the Python hashes
    # then disagree on which flows are kept (40010 is left out).
    cut = "ports = bpf_ntohl(*(__u32 *)l4);"
    assert flow_abi.HELPER_TEMPLATE.count(cut) == 1
    monkeypatch.setattr(flow_abi, "HELPER_TEMPLATE",
                        flow_abi.HELPER_TEMPLATE.replace(
                          cut, "ports = *(__u32 *)l4;"))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_an_object_with_another_seed_goes_red(self, monkeypatch):
    # A seed the Python does not share: 40005 is then left out where
    # the model keeps it.
    cut = "#define FWL_FLOW_SEED 0x{seed:08X}u"
    assert flow_abi.C_DECL_TEMPLATE.count(cut) == 1
    monkeypatch.setattr(flow_abi, "C_DECL_TEMPLATE",
                        flow_abi.C_DECL_TEMPLATE.replace(
                          cut, "#define FWL_FLOW_SEED (0x{seed:08X}u ^ 1u)"))
    statuses = _statuses(fwl_runner.run_case(pkt.load(
      _DIR / "seq_the_sample_comes_before_the_budget.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @pytest.mark.parametrize("path", _SERVICE, ids=lambda p: p.stem)
  def test_a_model_without_the_service_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "_flow_service", lambda *a: "")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _SERVICE, ids=lambda p: p.stem)
  def test_an_object_without_the_service_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(flow_abi, "SVC4_TEMPLATE", "")
    monkeypatch.setattr(flow_abi, "SVC6_TEMPLATE", "")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("cut,paste,stem", [
    # The hook constant: an egress flow named as ingress.
    ("ev->hook = {hook};", "ev->hook = 1;",
     "pass_an_egress_flow_names_the_egress_hook"),
    # The ports read from the wrong offset.
    ("ev->src_port = ((__u16)l4[0] << 8) | l4[1];",
     "ev->src_port = ((__u16)l4[2] << 8) | l4[3];",
     "pass_a_new_flow_is_recorded_with_its_rule"),
    # IPv6 addresses cut to four bytes.
    ("__builtin_memcpy(ev->src, &ip6->saddr, 16);",
     "__builtin_memcpy(ev->src, &ip6->saddr, 4);",
     "pass_an_ipv6_flow_records_both_addresses"),
    # The window never reopens.
    ("w->start_ns = now;\n      w->count = 0;", "w->start_ns = now;",
     "seq_the_budget_suppresses_past_its_rate"),
    # A recorded flow counted as suppressed.
    ("slot = fwl_flow_submit(ctx, rule, now);",
     "fwl_flow_submit(ctx, rule, now);",
     "pass_a_new_flow_is_recorded_with_its_rule"),
    # The reverse key's ports the wrong way round: no frontend found.
    ("rk->sport = bpf_htons(ev->dst_port);\n      rk->dport = "
     "bpf_htons(ev->src_port);\n      rk->proto = ev->proto;\n"
     "      struct fwl_svc_rev_val",
     "rk->sport = bpf_htons(ev->src_port);\n      rk->dport = "
     "bpf_htons(ev->dst_port);\n      rk->proto = ev->proto;\n"
     "      struct fwl_svc_rev_val",
     "pass_a_flow_to_a_service_names_the_frontend"),
  ])
  def test_a_broken_helper_goes_red(self, monkeypatch, cut, paste, stem):
    where = ("SVC4_TEMPLATE" if "fwl_svc_rev_val" in cut
             else "HELPER_TEMPLATE")
    text = getattr(flow_abi, where)
    assert text.count(cut) == 1, cut
    monkeypatch.setattr(flow_abi, where, text.replace(cut, paste))
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses
