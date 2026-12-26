"""The Layer 7 park's ABI: one layout in four places.

`l7_abi.py` states it; the emitter writes it into every object with a
park (`struct fwl_conn_value`, `struct fwl_l7_event`);
`include/f/types.h` and `include/f/l7_abi.h` are how fwd and f-l7 read
it. Each test here compiles or reads one of the others and holds it to
`l7_abi`, so a field moved in one place fails here rather than as a
plausible wrong verdict on a box.
"""
import re
import struct
from pathlib import Path

import pytest

from fwl import bpf_runner, emitter, l7_abi, l7_relabel

_REPO = Path(__file__).resolve().parents[3]
_L7_H = _REPO / "include" / "f" / "l7_abi.h"
_TYPES_H = _REPO / "include" / "f" / "types.h"


def _asserts(struct_name: str, offsets: dict[str, int]) -> str:
  return "".join(
    f"_Static_assert(__builtin_offsetof(struct {struct_name}, {field}) "
    f"== {off}, \"{struct_name}.{field}\");\n"
    for field, off in offsets.items())


def _compile(src: str) -> None:
  try:
    bpf_runner.check_compiles(src)
  except bpf_runner.BpfUnavailable as exc:
    pytest.skip(str(exc))


class TestConntrackValue:
  def test_it_keeps_its_24_bytes(self):
    """A pinned `conntrack` an older datapath made is adopted only if
    the definition is the same, so the value may not grow."""
    assert l7_abi.CT_VALUE_SIZE == 24

  def test_round_trip(self):
    v = l7_abi.CtValue(last_seen_ns=1 << 40, packets=7, l7_base=0xFFFFFFFF,
                       state=0x81, l7_state=l7_abi.L7_ALLOW, l7_guard=1517,
                       l7_copies=192, l7_rule=l7_abi.RULE_BYPASS,
                       l7_released=16389)
    assert l7_abi.CtValue.unpack(v.pack()) == v

  def test_an_older_entry_reads_none(self):
    """The layout before the park: a u64 packet count, the state, and
    seven zero bytes. Its L7 half must read as no state at all."""
    old = struct.pack("<QQB7x", 123, 99, 0x01)
    v = l7_abi.CtValue.unpack(old)
    assert (v.packets, v.l7_base, v.state) == (99, 0, 0x01)
    assert v.l7_state == l7_abi.L7_NONE
    assert (v.l7_guard, v.l7_copies, v.l7_rule, v.l7_released) == (
      0, 0, 0, 0)

  def test_the_offsets_are_the_emitters(self):
    _compile(emitter._HEADER + emitter._CONNTRACK_DECL
             + _asserts("fwl_conn_value", l7_abi.CT_VALUE_OFFSETS)
             + "_Static_assert(sizeof(struct fwl_conn_value) == 24, \"\");\n")

  def test_the_offsets_are_fwds(self):
    """`include/f/types.h` compiled as the BPF side compiles it."""
    text = _TYPES_H.read_text()
    _compile(text + _asserts("ConnValue", l7_abi.CT_VALUE_OFFSETS)
             + "_Static_assert(sizeof(struct ConnValue) == 24, \"\");\n")

  def test_a_short_value_is_refused(self):
    with pytest.raises(l7_abi.L7AbiError):
      l7_abi.CtValue.unpack(b"\0" * 16)


def _event(**over) -> bytes:
  fields = dict(magic=l7_abi.MAGIC, version=l7_abi.VERSION,
                kind=l7_abi.KIND_PENDING, family=4, flags=0, zone_id=7,
                base_seq=1000, ifindex=2, egress_ifindex=0, l4_off=20,
                gso_size=0, len=3, pkt_len=43, ts_ns=5, stamp=0)
  fields.update(over)
  key = (bytes([10, 0, 0, 2]) + b"\0" * 12, bytes([198, 51, 100, 7])
         + b"\0" * 12, 61440, 443, fields["family"])
  wire = (key[0], key[1], 40000, 443, fields["family"])
  head = struct.pack(
    l7_abi.EVENT_FORMAT, fields["magic"], fields["version"], fields["kind"],
    fields["family"], fields["flags"], fields["zone_id"],
    fields["base_seq"], fields["ifindex"], fields["egress_ifindex"],
    fields["l4_off"], fields["gso_size"], fields["len"], 0,
    fields["pkt_len"], 0, fields["stamp"].to_bytes(3, "little"),
    fields["ts_ns"], *key, *wire)
  return head + b"abc"


class TestEvent:
  def test_the_header_is_128_bytes(self):
    assert l7_abi.EVENT_SIZE == 128
    assert l7_abi.TUPLE_SIZE == 40

  def test_decode(self):
    ev = l7_abi.decode(_event())
    assert ev.kind == l7_abi.KIND_PENDING
    assert ev.key == l7_abi.Tuple(4, "10.0.0.2", "198.51.100.7", 61440, 443)
    assert ev.wire.sport == 40000
    assert (ev.base_seq, ev.l4_off, ev.pkt_len) == (1000, 20, 43)
    assert ev.data == b"abc"
    assert ev.stamp == 0

  def test_the_stamp_is_three_bytes_little_endian(self):
    ev = l7_abi.decode(_event(stamp=0xABCDEF))
    assert ev.stamp == 0xABCDEF
    raw = _event(stamp=0x010203)
    off = l7_abi.EVENT_OFFSETS["stamp"]
    assert raw[off:off + 3] == bytes([3, 2, 1])
    assert l7_abi.STAMP_MAX == 0xFFFFFF

  @pytest.mark.parametrize("over", [
    {"magic": 0x464C3746}, {"version": 2}, {"kind": 2}, {"family": 5},
    {"len": 4}, {"len": l7_abi.COPY_MAX + 1},
  ])
  def test_what_is_not_this_layout_is_refused(self, over):
    with pytest.raises(l7_abi.L7AbiError):
      l7_abi.decode(_event(**over))

  def test_a_short_record_is_refused(self):
    with pytest.raises(l7_abi.L7AbiError):
      l7_abi.decode(_event()[:100])

  def test_the_offsets_are_the_emitters(self):
    """The C the emitter writes, compiled, against `EVENT_OFFSETS`."""
    offsets = {k: v for k, v in l7_abi.EVENT_OFFSETS.items()}
    _compile(emitter._HEADER + l7_abi.c_defines() + l7_abi.C_STRUCTS
             + _asserts("fwl_l7_event", offsets)
             + "_Static_assert(sizeof(struct fwl_l7_event) == 128, \"\");\n"
             + "_Static_assert(sizeof(struct fwl_l7_tuple) == 40, \"\");\n")


class TestTheCppHeader:
  """`include/f/l7_abi.h` read as text: its numbers are these numbers.
  (`tests/test_l7_abi.cc` pins its struct offsets to the same values.)"""

  @pytest.fixture(scope="class")
  def header(self):
    return _L7_H.read_text()

  def _const(self, header, name):
    m = re.search(rf"\b{name}\s*=\s*([^;]+);", header)
    assert m, f"{name} not in {_L7_H}"
    return m.group(1)

  def test_constants(self, header):
    def num(name):
      text = self._const(header, name).replace("'", "")
      text = re.sub(r"size_t\{(\d+)\}", r"\1", text).rstrip("u")
      return eval(text, {})  # noqa: S307 -- a literal from our header
    assert num("kEventMagic") == l7_abi.MAGIC
    assert num("kEventVersion") == l7_abi.VERSION
    assert num("kRuleNone") == l7_abi.RULE_NONE
    assert num("kRuleBypass") == l7_abi.RULE_BYPASS
    assert num("kFlagTruncated") == l7_abi.FLAG_TRUNCATED
    assert num("kCopyMax") == l7_abi.COPY_MAX
    assert num("kStampMax") == l7_abi.STAMP_MAX
    assert num("kCopiesPending") == l7_abi.COPIES_PENDING
    assert num("kCopiesMax") == l7_abi.COPIES_MAX
    assert num("kRings") == l7_abi.RINGS
    assert num("kRingBytes") == l7_abi.RING_BYTES
    assert num("kHeartbeatStaleNs") == l7_abi.HEARTBEAT_STALE_NS
    assert num("kCfgHeartbeat") == l7_abi.CFG_HEARTBEAT
    assert num("kCfgMark") == l7_abi.CFG_MARK
    assert num("kCfgSlots") == l7_abi.CFG_SLOTS
    assert num("kCfgLinkMark") == l7_abi.CFG_LINK_MARK
    assert num("kCfgTerminateMark") == l7_abi.CFG_TERMINATE_MARK
    assert num("kRelabelRequestSize") == l7_relabel.REQUEST_SIZE
    assert num("kRelabelKeyMax") == 40
    assert num("kRelabelBad") == l7_relabel.BAD
    assert num("kRelabelChanged") == l7_relabel.CHANGED
    assert num("kRelabelWritten") == l7_relabel.WRITTEN
    assert num("kRelabelGone") == l7_relabel.GONE

  def test_the_relabel_request(self, header):
    """`RelabelRequest`'s fields in `REQUEST_FORMAT`'s order (its
    offsets are pinned in tests/test_l7_decided.cc)."""
    m = re.search(r"struct RelabelRequest \{\n(.*?)\n\};", header, re.S)
    assert m
    names = re.findall(r" (\w+)(?:\{\}| = 0);", m.group(1))
    assert names == ["key", "rule", "to_rule", "tag", "to_tag", "deny",
                     "pad"]
    assert list(l7_relabel.REQUEST_OFFSETS) == names[:-1]
    assert struct.calcsize(l7_relabel.REQUEST_FORMAT) == 48

  def test_states_and_kinds(self, header):
    for name, value in (("kNone", l7_abi.L7_NONE),
                        ("kPending", l7_abi.L7_PENDING),
                        ("kAllow", l7_abi.L7_ALLOW),
                        ("kDeny", l7_abi.L7_DENY),
                        ("kTerminate", l7_abi.L7_TERMINATE)):
      assert re.search(rf"{name} = {value},", header), name
    assert re.search(rf"kGuard = {l7_abi.KIND_GUARD},", header)

  def test_stat_names(self, header):
    m = re.search(r"kStatNames = \{(.*?)\};", header, re.S)
    assert m
    assert re.findall(r'"(\w+)"', m.group(1)) == list(l7_abi.STATS)
    assert re.search(rf"kStatNames\s*=|, {len(l7_abi.STATS)}> kStatNames",
                     header)

  def test_map_names(self, header):
    m = re.search(r"kRingMaps = \{(.*?)\};", header, re.S)
    assert re.findall(r'"(\w+)"', m.group(1)) == list(l7_abi.RING_MAPS)
    assert f'kCfgMap = "{l7_abi.CFG_MAP}"' in header
    assert f'kStatsMap = "{l7_abi.STATS_MAP}"' in header
    assert f'kLocalMap4 = "{l7_abi.LOCAL_MAPS[0]}"' in header
    assert f'kLocalMap6 = "{l7_abi.LOCAL_MAPS[1]}"' in header
    assert f"kLocalMax = {l7_abi.LOCAL_MAX};" in header
    assert f'kHopMap = "{l7_abi.HOP_MAP}"' in header
    assert f"kHopIngress = 0x{l7_abi.HOP_INGRESS:08X}u;" in header
    assert f'kInjectMap = "{l7_abi.INJECT_MAP}"' in header
    assert f"kInjectMax = {l7_abi.INJECT_MAX};" in header
    assert f"kInjectNative = {l7_abi.INJECT_NATIVE};" in header
    assert f"kInjectGeneric = {l7_abi.INJECT_GENERIC};" in header
    assert f'kSealMap = "{l7_abi.SEAL_MAP}"' in header
    assert f"kSealSize = {l7_abi.SEAL_SIZE};" in header
    assert f"kSealSlots = {l7_abi.SEAL_SLOTS};" in header
    assert f"kSealCurrent = {l7_abi.SEAL_CURRENT};" in header
    assert f"kSealPrevious = {l7_abi.SEAL_PREVIOUS};" in header
    assert f'kRefusalMap = "{l7_abi.REFUSAL_MAP}"' in header

  def test_refusal_reasons(self, header):
    m = re.search(r"kRefusalReasons = \{(.*?)\};", header, re.S)
    names = re.findall(r'"(\w+)"', m.group(1))
    assert names[0] == "unknown"
    assert {i: n for i, n in enumerate(names) if i} == l7_abi.REFUSAL_REASONS
    want = f"static_assert(sizeof(RawRefusal) == {l7_abi.REFUSAL_SIZE});"
    assert want in header


class TestTheEmittersDefines:
  def test_every_stat_has_its_slot(self):
    text = l7_abi.c_defines()
    for i, name in enumerate(l7_abi.STATS):
      assert f"#define FWL_L7_ST_{name.upper()} {i}\n" in text
    assert f"#define FWL_L7_ST_SLOTS {len(l7_abi.STATS)}\n" in text
