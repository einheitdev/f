"""IPv6 conntrack: `conntrack6`, in a unit that parses IPv6.

A program that reads `conntrack(pkt).state` and has the IPv6 parse path
tracks IPv6 flows in a map of their own, with the IPv4 map's value and
the IPv4 rules: a hit either way is established, a SYN-less TCP miss
invalid, an ICMPv6 error naming a tracked flow related. These tests
hold the emitter, the manifest and the `.pkt` loader to that, and plant
the defects the `37_conntrack6` corpus exists to catch -- in each
oracle separately -- and require it to go red.
"""
import ipaddress
import struct
from pathlib import Path

import pytest

from fwl import analyzer, bpf_runner, emitter, interpreter, parser, pkt
from fwl import runner as fwl_runner

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "37_conntrack6"

# Cases whose verdicts depend on an IPv6 entry being created and found:
# with IPv6 untracked, each of them changes at least one verdict.
_TRACKING_CASES = [_DIR / f"{n}.pkt" for n in (
  "seq_tcp6_reply_is_established",
  "seq_tcp6_bare_ack_is_invalid",
  "seq_udp6_answer_is_established",
  "seq_icmp6_echo_reply_is_established",
  "seq_icmp6_too_big_is_related",
  "seq_families_do_not_share_entries",
  "seq_tier2_tracks_v6",
  "seq_tc_endpoint_tracks_v6",
  "pass_seeded_v6_flow_is_established",
)]

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

_DUAL = (
  "@xdp(e0)\n"
  "allow if conntrack(pkt).state == established\n"
  "allow if pkt.src_ip6 in 2001:db8::/32\n"
  "default drop\n"
)
_V4_ONLY = (
  "@xdp(e0)\n"
  "allow if conntrack(pkt).state == established\n"
  "allow if pkt.src_ip in 10.0.0.0/8\n"
  "default drop\n"
)


def _analyze(src: str):
  return analyzer.analyze(parser.parse(src))


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


class TestEmission:
  """What the emitter declares, and when."""

  def test_a_dual_stack_stateful_unit_declares_conntrack6(self):
    src = emitter.emit(_analyze(_DUAL))
    assert "} conntrack6 SEC(\".maps\");" in src
    assert "fwl_ct6_icmp_related" in src
    assert "&conntrack6, &_ct6_ck" in src

  def test_an_ipv4_only_unit_is_emitted_as_before(self):
    # No IPv6 surface: not one byte of the IPv6 machinery, so every
    # IPv4-only policy keeps the C (and the map set) it had.
    src = emitter.emit(_analyze(_V4_ONLY))
    assert "conntrack6" not in src
    assert "ct_v6" not in src
    assert "fwl_conn_key6" not in src

  def test_a_v6_unit_without_conntrack_declares_nothing(self):
    src = emitter.emit(_analyze(
      "@xdp(e0)\nallow if pkt.src_ip6 in 2001:db8::/32\ndefault drop\n"))
    assert "conntrack6" not in src

  def test_the_key_is_the_daemons_connkey6(self):
    # include/f/types.h ConnKey6, pinned by tests/test_types.cc: two
    # 16-byte addresses, two u16 ports, the protocol and three bytes of
    # padding -- 40 bytes, no compiler-inserted holes.
    decl = emitter._CONNTRACK6_DECL
    members = [line.strip() for line in decl.splitlines()[1:7]]
    assert members == [
      "__u32 src_addr[4];", "__u32 dst_addr[4];", "__u16 src_port;",
      "__u16 dst_port;", "__u8  proto;", "__u8  pad[3];",
    ]

  def test_a_split_pipeline_carries_the_v6_key(self):
    program = _analyze(
      "@xdp(e0)\n"
      "allow if conntrack(pkt).state == established\n"
      + "".join(f"drop if pkt.src_ip6 == 2001:db8::{i + 1:x} and "
                f"pkt.proto == tcp and pkt.dst_port == {1000 + i}\n"
                for i in range(60))
      + "default allow\n")
    members = dict((n, t) for t, n in emitter._scratch_members(
      program.programs[0]))
    for name in ("ct_v6", "ct_k6_s0", "ct_k6_s1", "ct_k6_d0", "ct_k6_d1"):
      assert name in members
    src = emitter.emit(program, split=True)
    with bpf_runner.compile_c(src):
      pass


class TestManifest:
  """`conntrack6` is persistent exactly when some unit declares it."""

  def test_named_when_a_zone_tracks_v6(self):
    names = emitter.persistent_map_names(_analyze(_DUAL))
    assert "conntrack6" in names
    assert "conntrack" in names

  def test_not_named_for_an_ipv4_only_policy(self):
    names = emitter.persistent_map_names(_analyze(_V4_ONLY))
    assert "conntrack6" not in names

  def test_not_in_the_defaults_for_older_bundles(self):
    # The list `fd` falls back on for a bundle with no
    # `persistent_maps` predates IPv6 tracking.
    assert "conntrack6" not in emitter.persistent_map_names()


class TestSeeds:
  """`state.conntrack` takes IPv6 flows, for `conntrack6`."""

  def test_a_v6_seed_is_an_ipv6_key(self):
    seed = pkt._parse_conntrack_seed([
      {"proto": "tcp", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2",
       "src_port": 1, "dst_port": 2},
      {"proto": "icmp6", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2"},
    ])
    assert seed[0] == ("tcp", ipaddress.IPv6Address("2001:db8::1"),
                       ipaddress.IPv6Address("2001:db8::2"), 1, 2)
    assert seed[1][0] == "icmp6"

  def test_icmp_is_not_an_ipv6_protocol(self):
    with pytest.raises(ValueError, match="tcp/udp/icmp6"):
      pkt._parse_conntrack_seed([
        {"proto": "icmp", "src_ip": "2001:db8::1",
         "dst_ip": "2001:db8::2"}])

  def test_icmp6_is_not_an_ipv4_protocol(self):
    with pytest.raises(ValueError, match="tcp/udp/icmp"):
      pkt._parse_conntrack_seed([
        {"proto": "icmp6", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"}])

  def test_each_family_seeds_its_own_map(self):
    maps = fwl_runner._build_conntrack_map_init((
      ("tcp", 0x0A000001, 0x0A000002, 1000, 80),
      ("udp", ipaddress.IPv6Address("2001:db8::1"),
       ipaddress.IPv6Address("2001:db8::2"), 5353, 53),
    ))
    assert set(maps) == {"conntrack", "conntrack6"}
    (key6,) = maps["conntrack6"]
    assert len(key6) == 40
    assert key6[:16] == ipaddress.IPv6Address("2001:db8::1").packed
    assert key6[32:37] == struct.pack("<HHB", 5353, 53, 17)
    (key4,) = maps["conntrack"]
    assert len(key4) == 16


class TestIcmp6ErrorBuilder:
  """`icmp6err` builds the datagram RELATED reads, and nothing else."""

  def test_it_carries_the_embedded_flow(self):
    built = pkt.build_packet(pkt.parse_builder(
      'icmp6err(src_ip="2001:db8::ff", dst_ip="2001:db8::1", type=2, '
      'mtu=1280, inner_proto="udp", inner_src_ip="2001:db8::1", '
      'inner_dst_ip="2001:db8::2", inner_src_port=5, inner_dst_port=6)'))
    raw = built.raw
    # Ethernet 14, IPv6 40, ICMPv6 8, inner IPv6 40, inner L4 8.
    assert len(raw) == 14 + 40 + 8 + 40 + 8
    assert raw[14 + 6] == 58
    assert raw[54] == 2
    assert struct.unpack(">I", raw[58:62])[0] == 1280
    assert raw[62 + 6] == 17
    assert struct.unpack(">HH", raw[102:106]) == (5, 6)
    assert built.fields["_inner_src_ip"] == "2001:db8::1"
    assert built.fields["icmp6_type"] == 2

  def test_only_tcp_udp_and_icmp6_are_embedded(self):
    with pytest.raises(ValueError, match="tcp/udp/icmp6"):
      pkt.build_packet(pkt.parse_builder('icmp6err(inner_proto="icmp")'))


class TestTheCorpusIsNotVacuous:
  """Each oracle, broken on its own, fails the corpus."""

  @pytest.mark.parametrize("path", _TRACKING_CASES, ids=lambda p: p.stem)
  def test_an_interpreter_that_tracks_no_v6_goes_red(self, monkeypatch,
                                                     path):
    monkeypatch.setattr(interpreter, "_tracks_v6", lambda program: False)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  def test_an_interpreter_that_never_relates_v6_goes_red(self, monkeypatch):
    monkeypatch.setattr(interpreter, "_icmp6_inner_key", lambda packet: None)
    statuses = _statuses(fwl_runner.run_case(
      pkt.load(_DIR / "seq_icmp6_too_big_is_related.pkt")))
    assert statuses["interpreter"] == "fail", statuses

  def test_an_interpreter_that_merges_the_families_goes_red(
      self, monkeypatch):
    # IPv6 addresses keyed as the IPv4 key's integers: a v4 entry with
    # the same ports would then cover a v6 segment.
    real = interpreter._ct_key

    def merged(packet, v6=False):
      key = real(packet, v6)
      if key is None:
        return None
      proto, src, dst, sport, dport = key
      return (proto, 0, 0, sport, dport)

    monkeypatch.setattr(interpreter, "_ct_key", merged)
    statuses = _statuses(fwl_runner.run_case(
      pkt.load(_DIR / "seq_families_do_not_share_entries.pkt")))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _TRACKING_CASES, ids=lambda p: p.stem)
  def test_an_object_that_tracks_no_v6_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(emitter, "_tracks_v6", lambda zp: False)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_an_object_that_never_relates_v6_goes_red(self, monkeypatch):
    cut = "if (ic->type < 1 || ic->type > 4) return 0;"
    assert cut in emitter._CONNTRACK6_HELPERS
    monkeypatch.setattr(
      emitter, "_CONNTRACK6_HELPERS",
      emitter._CONNTRACK6_HELPERS.replace(cut, "return 0;", 1))
    statuses = _statuses(fwl_runner.run_case(
      pkt.load(_DIR / "seq_icmp6_too_big_is_related.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_an_object_that_creates_no_v6_entry_goes_red(self, monkeypatch):
    real = emitter._emit_ct_create
    monkeypatch.setattr(emitter, "_emit_ct_create",
                        lambda indent="    ", ct6=False, hook=None:
                        real(indent, hook=hook))
    statuses = _statuses(fwl_runner.run_case(
      pkt.load(_DIR / "seq_tcp6_reply_is_established.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses
