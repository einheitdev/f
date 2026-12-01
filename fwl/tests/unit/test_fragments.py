"""IP fragments through the address translations: the builders, the
model, the oracle's checks, the corpus, and vacuity.

`tests/corpus/43_fragments` runs sequences of fragments -- a first
fragment, then later ones, which carry no transport header -- through
the spec, the interpreter and BPF_PROG_TEST_RUN, for the Services
translation and its reverse, the masquerade and its reverse, and a
NodePort sent on to another node, in both families. This file holds
the fragment builders to the wire format, the model's fragment table
to what it promises, the BPF oracle's fragment checksum check to what
it must notice, that a policy with neither translation compiles to the
bytes it always did, and plants defects -- in the interpreter and in
the emitted C -- each of which must turn a corpus case red in the
oracle it was planted in.
"""

import struct
from pathlib import Path

import pytest

from fwl import analyzer, emitter, interpreter, parser, pkt
from fwl import runner as fwl_runner

from .test_services import _SKIP_NO_BPF, _statuses

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "43_fragments"
_CASES = sorted(_DIR.glob("*.pkt"))


def _cases(*parts: str) -> list[Path]:
  return [p for p in _CASES if any(s in p.stem for s in parts)]


def _build(text: str) -> pkt.Packet:
  return pkt.build_packet(pkt.parse_builder(text))


def _ones_sum(data: bytes) -> int:
  if len(data) % 2:
    data += b"\x00"
  s = sum((data[i] << 8) | data[i + 1] for i in range(0, len(data), 2))
  while s >> 16:
    s = (s & 0xFFFF) + (s >> 16)
  return s


# --- the builders --------------------------------------------------------


class TestBuilders:
  """One fragment of a datagram, as a sender's stack would cut it."""

  def test_an_ipv4_first_fragment(self):
    p = _build('udp(src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=1000, '
               'dst_port=53, frag_id=4660)')
    ip = p.raw[14:34]
    total, ident, word = struct.unpack(">HHH", ip[2:8])
    assert (total, ident, word) == (20 + pkt.FRAG_FIRST_LEN, 4660, 0x2000)
    assert _ones_sum(ip) == 0xFFFF
    seg = p.raw[34:]
    assert len(seg) == pkt.FRAG_FIRST_LEN
    # The UDP length and checksum are the whole datagram's: header and
    # zeros, FRAG_DATAGRAM_LEN bytes.
    assert struct.unpack(">H", seg[4:6])[0] == pkt.FRAG_DATAGRAM_LEN
    pseudo = ip[12:20] + bytes([0, 17]) + struct.pack(
      ">H", pkt.FRAG_DATAGRAM_LEN)
    assert _ones_sum(pseudo + seg) == 0xFFFF
    f = p.fields
    assert (f["src_port"], f["dst_port"]) == (1000, 53)
    assert f["_frag_l4"] == (1000, 53, None)
    assert (f["_frag_id"], f["_frag_offset"], f["_frag_more"]) == (
      4660, 0, True)
    assert "frag_id" not in f

  def test_an_ipv4_later_fragment(self):
    p = _build('udp(src_ip="10.0.0.1", dst_ip="10.0.0.2", frag_id=4660, '
               'frag_offset=24)')
    ip = p.raw[14:34]
    total, ident, word = struct.unpack(">HHH", ip[2:8])
    assert (total, ident, word) == (20 + pkt.FRAG_LATER_LEN, 4660, 3)
    assert p.raw[34:] == bytes(pkt.FRAG_LATER_LEN)
    # No transport header: the rules read no port, as the program's do.
    assert "src_port" not in p.fields and "dst_port" not in p.fields
    assert "_frag_l4" not in p.fields
    assert p.fields["proto"] == "udp"

  def test_an_ipv6_first_fragment(self):
    p = _build('udp6(src_ip="fd00::1", dst_ip="fd00::2", src_port=1000, '
               'dst_port=53, frag_id=305419896)')
    assert p.raw[20] == 44
    plen = struct.unpack(">H", p.raw[18:20])[0]
    assert plen == 8 + pkt.FRAG_FIRST_LEN
    nh, _, word, ident = struct.unpack(">BBHI", p.raw[54:62])
    assert (nh, word, ident) == (17, 1, 305419896)
    seg = p.raw[62:]
    pseudo = (p.raw[22:54] + struct.pack(">I", pkt.FRAG_DATAGRAM_LEN)
              + bytes([0, 0, 0, 17]))
    assert _ones_sum(pseudo + seg) == 0xFFFF
    f = p.fields
    # The prelude reads next header 44 and nothing behind it.
    assert f["proto"] == pkt.FRAG6_PROTO
    assert "src_port" not in f
    assert f["_frag_proto"] == "udp"
    assert f["_frag_l4"] == (1000, 53, None)

  def test_an_ipv6_later_fragment(self):
    p = _build('icmp6(src_ip="fd00::1", dst_ip="fd00::2", frag_id=9, '
               'frag_offset=24, more_fragments=true)')
    nh, _, word, ident = struct.unpack(">BBHI", p.raw[54:62])
    assert (nh, word, ident) == (58, 24 | 1, 9)
    assert p.raw[62:] == bytes(pkt.FRAG_LATER_LEN)
    assert p.fields["_frag_proto"] == "icmp6"
    assert "icmp6_type" not in p.fields

  def test_a_frame_without_frag_id_is_the_frame_it_always_was(self):
    plain = _build('udp(src_ip="10.0.0.1", dst_ip="10.0.0.2")')
    assert struct.unpack(">HH", plain.raw[18:22]) == (0, 0)
    assert not any(k.startswith("_frag") for k in plain.fields)

  @pytest.mark.parametrize("text", [
    'udp(frag_offset=24)',
    'udp(frag_id=1, frag_offset=12)',
    'udp(frag_id=70000)',
    'udp(frag_id=1, more_fragments=1)',
    'udp6(frag_id=-1)',
  ])
  def test_refusals(self, text):
    with pytest.raises(ValueError):
      _build(text)


# --- the model -----------------------------------------------------------


class TestModel:
  """`frag_view` and `frag_result`, the model of `fwl_frag`."""

  _FIRST = ('udp(src_ip="10.0.0.1", dst_ip="10.96.0.10", src_port=1000, '
            'dst_port=53, frag_id=7)')
  _LATER = ('udp(src_ip="10.0.0.1", dst_ip="10.96.0.10", frag_id=7, '
            'frag_offset=24)')

  def test_a_later_fragment_reads_its_firsts_ports(self):
    frags: dict = {}
    view, later = interpreter.frag_view(_build(self._FIRST).fields, frags)
    assert not later and view["dst_port"] == 53
    view, later = interpreter.frag_view(_build(self._LATER).fields, frags)
    assert later
    assert (view["src_port"], view["dst_port"]) == (1000, 53)

  def test_a_later_fragment_alone_is_read_as_it_is(self):
    packet = _build(self._LATER).fields
    view, later = interpreter.frag_view(packet, {})
    assert view is packet and not later

  def test_another_datagram_is_another_key(self):
    frags: dict = {}
    interpreter.frag_view(_build(self._FIRST).fields, frags)
    other = _build(self._LATER.replace("frag_id=7", "frag_id=8")).fields
    assert interpreter.frag_view(other, frags)[0] is other

  def test_an_ipv6_fragment_is_read_with_its_upper_layer(self):
    packet = _build('udp6(src_ip="fd00::1", dst_ip="fd00::2", '
                    'src_port=1000, dst_port=53, frag_id=1)').fields
    view, _ = interpreter.frag_view(packet, {})
    assert view["proto"] == "udp" and view["dst_port"] == 53

  def test_an_icmp_error_fragment_is_not_read(self):
    packet = dict(_build('icmp(src_ip="10.0.0.1", dst_ip="10.0.0.2", '
                         'frag_id=1)').fields)
    packet["_frag_l4"] = (None, None, 3)
    view, _ = interpreter.frag_view(packet, {})
    assert view is packet

  def test_a_later_fragment_shows_no_port_rewrite(self):
    frags: dict = {}
    interpreter.frag_view(_build(self._FIRST).fields, frags)
    work = _build(self._LATER).fields
    view, later = interpreter.frag_view(work, frags)
    rewrite = {"dst_ip": "10.244.0.30", "dst_port": 5353}
    seen, shown = interpreter.frag_result(work, view, later,
                                          {**view, **rewrite}, rewrite)
    assert shown == {"dst_ip": "10.244.0.30"}
    assert seen["dst_ip"] == "10.244.0.30" and "dst_port" not in seen

  def test_a_first_fragment_carries_its_new_ports_on(self):
    work = _build(self._FIRST).fields
    view, later = interpreter.frag_view(work, {})
    rewrite = {"dst_ip": "10.244.0.30", "dst_port": 5353}
    seen, shown = interpreter.frag_result(work, view, later,
                                          {**view, **rewrite}, rewrite)
    assert shown == rewrite
    assert seen["_frag_l4"] == (1000, 5353, None)


# --- the BPF oracle's checks ------------------------------------------------


class TestOracleChecks:
  """What the BPF oracle reads off a fragment it got back."""

  def test_a_first_fragments_checksum_is_checked(self):
    raw = bytearray(_build('udp(src_ip="10.0.0.1", dst_ip="10.0.0.2", '
                           'frag_id=1)').raw)
    assert fwl_runner._checksum_diag(bytes(raw)) is None
    raw[34 + 7] ^= 1
    assert "UDP checksum invalid" in fwl_runner._checksum_diag(bytes(raw))

  def test_an_ipv6_first_fragments_checksum_is_checked(self):
    raw = bytearray(_build('icmp6(src_ip="fd00::1", dst_ip="fd00::2", '
                           'frag_id=1)').raw)
    assert fwl_runner._checksum_diag(bytes(raw)) is None
    raw[38] ^= 1
    assert "ICMPv6 checksum invalid" in fwl_runner._checksum_diag(
      bytes(raw))

  @pytest.mark.parametrize("builder,at", [
    ('udp(src_ip="10.0.0.1", dst_ip="10.0.0.2", frag_id=1, '
     'frag_offset=24)', 34 + 2),
    ('udp6(src_ip="fd00::1", dst_ip="fd00::2", frag_id=1, '
     'frag_offset=24)', 62 + 6),
  ])
  def test_a_later_fragments_payload_is_checked(self, builder, at):
    raw = bytearray(_build(builder).raw)
    assert fwl_runner._checksum_diag(bytes(raw)) is None
    raw[at] = 0x14
    assert "payload changed" in fwl_runner._checksum_diag(bytes(raw))

  def test_the_decoder_reads_no_ports_in_a_later_fragment(self):
    out = fwl_runner._decode_output_packet(_build(
      'udp(src_ip="10.0.0.1", dst_ip="10.0.0.2", frag_id=1, '
      'frag_offset=24)').raw)
    assert "src_port" not in out and out["dst_ip"] == "10.0.0.2"

  def test_the_decoder_reads_ports_behind_a_fragment_header(self):
    out = fwl_runner._decode_output_packet(_build(
      'udp6(src_ip="fd00::1", dst_ip="fd00::2", src_port=7, dst_port=9, '
      'frag_id=1)').raw)
    assert (out["src_port"], out["dst_port"]) == (7, 9)
    later = fwl_runner._decode_output_packet(_build(
      'udp6(src_ip="fd00::1", dst_ip="fd00::2", frag_id=1, '
      'frag_offset=24)').raw)
    assert "src_port" not in later


# --- the emitter ---------------------------------------------------------


_TABLES = """\
table services {
  kind = service
  max = 64
  backends = svc_backends
  source = "/var/lib/f/tables/services.txt"
  writable = true
}
table svc_backends {
  kind = backend
  max = 256
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}
"""


def _program(text: str):
  return analyzer.analyze(parser.parse(text))


class TestEmitter:
  """Where `fwl_frag` is, and where it is not."""

  def test_a_policy_with_no_translation_has_no_fragment_table(self):
    files = emitter.emit_bundle(_program(
      "endpoints pods\n@tc_ingress(pods)\nallow\n"))
    assert not any("fwl_frag" in text for text in files.values())

  def test_every_object_of_a_services_zone_declares_it_once(self):
    files = emitter.emit_bundle(_program(
      _TABLES + "endpoints pods { services = services }\n"
      "@tc_ingress(pods)\nallow\n"))
    for name in ("pods.tc_ingress.bpf.c", "pods.tc_egress.bpf.c"):
      assert files[name].count("} fwl_frag SEC(") == 1, name
      assert "fwl_frag4(ip, data_end, &h)" in files[name]

  def test_the_table_is_shared_and_not_kept_across_a_reload(self):
    kind = emitter._map_kind(emitter.FRAG_MAP)
    assert kind.scope is emitter.MapScope.SHARED
    assert kind.lifetime is emitter.MapLifetime.POLICY
    assert emitter.FRAG_MAP not in emitter.persistent_map_names()


# --- the corpus, and what makes it not vacuous ---------------------------


_FOLLOW = _cases("follow_the_first", "host_network_backend",
                 "are_given_the_frontend", "reach_the_pod",
                 "are_masqueraded", "remote_backend")
_V6 = [p for p in _FOLLOW
       if pkt.load(p).sequence[0].packet.fields.get("ether_type") == 0x86DD]


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 19
    assert len(_FOLLOW) >= 12
    assert len(_V6) >= 6

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _FOLLOW, ids=lambda p: p.stem)
  def test_an_interpreter_that_reads_no_fragment_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "frag_view",
                        lambda packet, frags: (packet, False))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  def test_an_interpreter_keying_no_identification_goes_red(
      self, monkeypatch):
    real = interpreter.frag_view

    def anonymous(packet, frags):
      if packet.get("_frag_id") is not None:
        packet = {**packet, "_frag_id": 0}
      return real(packet, frags)
    monkeypatch.setattr(interpreter, "frag_view", anonymous)
    for stem in ("seq_another_datagrams_fragment_is_left_alone",
                 "seq_a_later_fragment6_before_its_first_is_left_alone"):
      statuses = _statuses(fwl_runner.run_case(pkt.load(
        _DIR / f"{stem}.pkt")))
      assert statuses["interpreter"] == "fail", (stem, statuses)

  def test_an_interpreter_reading_the_first_fragments_old_ports_goes_red(
      self, monkeypatch):
    real = interpreter.frag_result

    def stale(work, view, later, packet, rewrite):
      seen, shown = real(work, view, later, packet, rewrite)
      if "_frag_l4" in work:
        seen = {**seen, "_frag_l4": work["_frag_l4"]}
      return seen, shown
    monkeypatch.setattr(interpreter, "frag_result", stale)
    for path in _cases("remote_backend"):
      statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
      assert statuses["interpreter"] == "fail", (path.stem, statuses)

  # The emitted program.

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _FOLLOW, ids=lambda p: p.stem)
  def test_an_object_that_forgets_first_fragments_goes_red(
      self, monkeypatch, path):
    self._plant(monkeypatch, "_FRAG_HELPERS",
                "  if (k->family) bpf_map_update_elem(&fwl_frag, k, h, "
                "BPF_ANY);\n", "")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,which,cut,paste", [
    # A later fragment never given its first fragment's bytes.
    ("seq_udp_fragments_to_a_clusterip_follow_the_first", "_FRAG_HELPERS",
     "    if (!got) return -1;\n    *h = *got;\n", "    return -1;\n"),
    # A later fragment's payload rewritten as if it held the ports.
    ("seq_udp_fragments_to_a_clusterip_follow_the_first", "_FRAG_HELPERS",
     "    *h = *got;\n    return 0;\n", "    *h = *got;\n    return off;\n"),
    ("seq_udp6_fragments_to_a_clusterip_follow_the_first",
     "_FRAG_HELPERS",
     "    *h = *got;\n    return 0;\n", "    *h = *got;\n    return off;\n"),
    # The identification left out of the key, either family.
    ("seq_another_datagrams_fragment_is_left_alone", "_FRAG_HELPERS",
     "    k.id = ip->id;\n", ""),
    ("seq_a_later_fragment6_before_its_first_is_left_alone",
     "_FRAG_HELPERS", "    k.id = fh->id;\n", ""),
    # The fragment header read as the transport header.
    ("seq_udp6_fragments_to_a_clusterip_follow_the_first",
     "_FRAG_HELPERS", "    l4 = (void *)(fh + 1);\n    off += 8;\n", ""),
    # The first fragment's ports written where an unfragmented packet's
    # are, into its fragment header.
    ("seq_udp6_fragments_to_a_host_network_backend",
     "_SVC6_HELPERS_TEMPLATE", "  *l4 = off;\n",
     "  *l4 = off ? FWL_FRAG_V6_L4 : 0;\n"),
    # A later fragment with no backend refused as if it had a header.
    ("seq_fragments_to_a_frontend_with_no_backend",
     "_SVC_XLATE_TEMPLATE", "      if (!l4) return XDP_DROP;\n", ""),
    # An IPv6 fragment with no backend refused, carrying no ports.
    ("seq_fragments6_to_a_frontend_with_no_backend_are_dropped",
     "_SVC6_XLATE_TEMPLATE",
     "      if (l4 != FWL_FRAG_V6_L4) return XDP_DROP;\n", ""),
    # The masquerade's later fragment read with no echo type.
    ("seq_a_large_ping_from_a_pod_is_masqueraded",
     "_MASQ_HELPERS_TEMPLATE", "    p->icmp_type = h.b[0];\n",
     "    p->icmp_type = h.b[0];\n    if (!off) p->icmp_type = 0;\n"),
    ("seq_a_large_ping6_from_a_pod_is_masqueraded",
     "_MASQ6_HELPERS_TEMPLATE", "    p->icmp_type = h.b[0];\n",
     "    p->icmp_type = off ? h.b[0] : 0;\n"),
    # The masquerade's first fragment given no transport header: its
    # checksum not updated for the new address.
    ("seq_udp_fragments_from_a_pod_are_masqueraded",
     "_MASQ_HELPERS_TEMPLATE", "  p->l4 = off;\n",
     "  p->l4 = 0;\n"),
  ])
  def test_a_broken_fragment_path_fails_on_bpf(self, monkeypatch, stem,
                                               which, cut, paste):
    self._plant(monkeypatch, which, cut, paste)
    statuses = _statuses(fwl_runner.run_case(pkt.load(
      _DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @staticmethod
  def _plant(monkeypatch, which, cut, paste):
    text = getattr(emitter, which)
    assert text.count(cut) == 1, (which, cut)
    monkeypatch.setattr(emitter, which, text.replace(cut, paste))
