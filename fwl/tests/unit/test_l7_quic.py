"""The oracles' QUIC Initial reader and builder (`fwl/fwl/l7_quic.py`),
and the park's UDP state machine (`l7_model.park_udp`).

RFC 9001's and RFC 9369's client Initials (`tests/data/l7/quic/`, from
the RFCs' Appendix A), real clients' Initials (`tests/fuzz/corpus/
quic/`, tests/fuzz/capture_quic.py), FIPS 197's AES vector and the
reader's answers datagram by datagram, which f-l7's own reader gives
too (tests/fuzz/differential.py holds the two together).
"""
from pathlib import Path

import pytest

from fwl import l7_abi, l7_hello, l7_model, l7_quic, pkt

_REPO = Path(__file__).resolve().parents[3]
_DATA = _REPO / "tests" / "data" / "l7" / "quic"
_CAPTURES = _REPO / "tests" / "fuzz" / "corpus" / "quic"


def _capture(name: str) -> list[bytes]:
  data = (_CAPTURES / name).read_bytes()
  out, at = [], 1
  while at + 2 <= len(data):
    n = int.from_bytes(data[at:at + 2], "big")
    out.append(data[at + 2:at + 2 + n])
    at += 2 + n
  return out


def _hello(sni: str) -> bytes:
  return l7_quic.hello_message(l7_hello.client_hello(sni=sni, alpn=["h3"]))


class TestTheCryptography:
  def test_aes_is_fips_197s(self):
    key = bytes(range(16))
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert l7_quic.aes128_encrypt_block(key, pt).hex() == (
      "69c4e0d86a7b0430d8cdb78070b4c55a")

  def test_gcm_round_trip_and_a_bad_tag(self):
    key, nonce = bytes(range(16)), bytes(12)
    sealed = l7_quic.gcm_seal(key, nonce, b"aad", b"plain text")
    assert l7_quic.gcm_open(key, nonce, b"aad", sealed) == b"plain text"
    bad = sealed[:-1] + bytes([sealed[-1] ^ 1])
    with pytest.raises(l7_quic.QuicError, match="decrypt"):
      l7_quic.gcm_open(key, nonce, b"aad", bad)

  @pytest.mark.parametrize("version,key,iv,hp", [
    (l7_quic.VERSION_1, "1f369613dd76d5467730efcbe3b1a22d",
     "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"),
    (l7_quic.VERSION_2, "8b1a0bc121284290a29e0971b5cd045d",
     "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9"),
  ])
  def test_keys_are_the_rfcs(self, version, key, iv, hp):
    k = l7_quic.initial_keys(version, bytes.fromhex("8394c8f03e515708"))
    assert (k.key.hex(), k.iv.hex(), k.hp.hex()) == (key, iv, hp)

  def test_no_keys_for_another_version(self):
    with pytest.raises(l7_quic.QuicError):
      l7_quic.initial_keys(0xFF00001D, b"\x01" * 8)


class TestTheReader:
  @pytest.mark.parametrize("rfc,version", [
    ("rfc9001", l7_quic.VERSION_1), ("rfc9369", l7_quic.VERSION_2)])
  def test_the_rfcs_client_initial(self, rfc, version):
    packet = (_DATA / f"{rfc}_client_initial.bin").read_bytes()
    crypto = (_DATA / f"{rfc}_client_crypto_frame.bin").read_bytes()
    h = l7_quic.read_header(packet)
    assert (h.type, h.version, h.dcid.hex()) == (
      l7_quic.INITIAL, version, "8394c8f03e515708")
    frames = l7_quic.open_initial(packet, h, l7_quic.initial_keys(version,
                                                                  h.dcid))
    assert frames.startswith(crypto) and len(frames) == 1162
    r = l7_quic.read_all([packet])
    assert r.status == l7_quic.HELLO
    assert (r.result.tls.sni, r.result.tls.alpn) == ("example.com",
                                                     ("alpn",))

  @pytest.mark.parametrize("name,sni,needed", [
    ("chrome-h3-1.bin", "chrome.example.test", 2),
    ("chromium-h3-1.bin", "chromium.example.test", 2),
    ("curl-openssl-h3-1.bin", "curl.example.test", 2),
    ("curl-openssl-h3-x25519-1.bin", "curl.example.test", 1),
    ("openssl-quic-1.bin", "openssl.example.test", 2),
    ("aioquic-v2-1.bin", "aioquic.example.test", 2),
  ])
  def test_real_clients(self, name, sni, needed):
    ds = _capture(name)
    r = l7_quic.Reader()
    for d in ds[:needed]:
      assert not r.done
      assert r.add(d) == l7_quic.KIND_INITIAL
    assert r.status == l7_quic.HELLO and r.result.tls.sni == sni
    # The client's retransmissions agree with what was read.
    assert all(r.add(d) == l7_quic.KIND_INITIAL for d in ds[needed:])

  def test_a_conflict_a_foreign_connection_and_the_servers_dcid(self):
    good = l7_quic.client_initials(_hello("good.example"))[0]
    evil = l7_quic.client_initials(_hello("evil.example"))[0]
    other = l7_quic.client_initials(_hello("good.example"),
                                    dcid=b"\x09" * 8)[0]
    r = l7_quic.Reader()
    assert r.add(good) == l7_quic.KIND_INITIAL
    assert r.result.tls.sni == "good.example"
    assert r.check(evil) == l7_quic.KIND_CONFLICT
    assert r.check(other) == l7_quic.KIND_FOREIGN
    # The server's CID as the DCID, the first DCID's keys: the same
    # connection, an ACK only.
    ack = l7_quic.seal_initial(l7_quic.VERSION_1, b"\xaa\xbb", b"",
                               2, b"\x02\x00\x00\x00\x00",
                               keys=l7_quic.initial_keys(
                                 l7_quic.VERSION_1, bytes(range(8))))
    assert r.check(ack) == l7_quic.KIND_INITIAL

  def test_two_frames_of_one_packet_that_disagree(self):
    good, evil = _hello("good.example"), _hello("evil.example")
    frames = (l7_quic.crypto_frames(good, [(0, len(good))])
              + l7_quic.crypto_frames(evil, [(0, len(evil))]))
    r = l7_quic.Reader()
    p = l7_quic.seal_initial(l7_quic.VERSION_1, bytes(range(8)), b"", 0,
                             frames)
    assert r.add(p) == l7_quic.KIND_CONFLICT
    assert r.status == l7_quic.NEED_MORE and r.prefix() == b""

  def test_chaos_and_order(self):
    ds = l7_quic.client_initials(_hello("chaos.example"), initials=2,
                                 chaos=True)
    r = l7_quic.Reader()
    assert r.add(ds[1]) == l7_quic.KIND_INITIAL and not r.done
    assert r.add(ds[0]) == l7_quic.KIND_INITIAL
    assert r.result.tls.sni == "chaos.example"

  def test_not_quic_and_cut_short(self):
    assert l7_quic.read_all([b"\x41" * 50]).status == l7_quic.NOT_QUIC
    assert l7_quic.read_all([b"\x12\x34"]).status == l7_quic.NOT_QUIC
    half = l7_quic.client_initials(_hello("a.example"), initials=2)[0]
    assert l7_quic.read_all([half]).status == l7_quic.MALFORMED

  def test_a_frame_no_initial_carries(self):
    frames = (l7_quic.crypto_frames(_hello("a.example"), [(0, 10)])
              + b"\x08\x00\x01a")
    r = l7_quic.Reader()
    p = l7_quic.seal_initial(l7_quic.VERSION_1, bytes(range(8)), b"", 0,
                             frames)
    assert r.add(p) == l7_quic.KIND_MALFORMED
    assert (r.status, r.error) == (l7_quic.MALFORMED, "bad_frame")


class TestTheBuilder:
  def test_quic_builds_an_initial_datagram(self):
    f = pkt.parse_builder(
      'quic(src_ip="10.0.0.2", dst_ip="203.0.113.9", sni="b.example", '
      'version=2, initials=2, part=1, chaos=true)')
    p = pkt.build_packet(f)
    assert p.fields["proto"] == "udp" and p.fields["dst_port"] == 443
    payload = p.fields["payload"]
    assert len(payload) >= l7_quic.MIN_INITIAL_DATAGRAM
    first = pkt.build_packet(pkt.parse_builder(
      'quic(sni="b.example", version=2, initials=2, part=0, chaos=true)'))
    r = l7_quic.read_all([first.fields["payload"], payload])
    assert r.status == l7_quic.HELLO and r.version == l7_quic.VERSION_2
    assert r.result.tls.sni == "b.example"


class TestTheUdpPark:
  NOW = 10_000_000_000

  def seg(self, payload=b"\x41" * 20):
    return l7_model.Segment(flags=0, paylen=len(payload),
                            parsed=l7_model.UDP,
                            quic=l7_model.quic_guarded(payload))

  def test_first_datagram_pends_and_is_held(self):
    out, e = l7_model.park(None, self.seg(), self.NOW, self.NOW, False)
    assert (out.drop, out.copy, out.stat, out.also) == (
      True, l7_abi.KIND_PENDING, "copy", "udp_new")
    assert e.l7_state == l7_abi.L7_PENDING and e.l7_base & 1

  def test_copies_are_capped(self):
    e = l7_abi.CtValue(l7_state=l7_abi.L7_PENDING,
                       l7_copies=l7_abi.COPIES_UDP)
    out, _ = l7_model.park(e, self.seg(), self.NOW, self.NOW, False)
    assert (out.drop, out.copy, out.stat) == (True, None, "copy_cap")

  def test_allowed_short_headers_pass_and_initials_are_guarded(self):
    e = l7_abi.CtValue(l7_state=l7_abi.L7_ALLOW, l7_rule=3)
    out, _ = l7_model.park(e, self.seg(), self.NOW, self.NOW, False)
    assert (out.drop, out.stat) == (False, "decided")
    initial = l7_quic.client_initials(_hello("a.example"))[0]
    out, e2 = l7_model.park(e, self.seg(initial), self.NOW, self.NOW, False)
    assert (out.drop, out.copy, out.stat) == (True, l7_abi.KIND_GUARD,
                                              "guard_copy")
    assert e2.l7_copies == 1

  @pytest.mark.parametrize("first,guarded", [
    (0xC0, True), (0xD0, False), (0xE0, False), (0xF0, True)])
  def test_which_long_headers_are_guarded_v1(self, first, guarded):
    # Version 1: Initial 0, 0-RTT 1, Handshake 2, Retry 3.
    payload = bytes([first]) + (1).to_bytes(4, "big") + bytes(20)
    assert l7_model.quic_guarded(payload) is guarded

  def test_another_version_is_guarded(self):
    payload = b"\xe0" + (0xFF00001D).to_bytes(4, "big") + bytes(20)
    assert l7_model.quic_guarded(payload)

  def test_fail_modes(self):
    e = l7_abi.CtValue(l7_state=l7_abi.L7_PENDING)
    out, _ = l7_model.park(e, self.seg(), self.NOW, 0, False)
    assert (out.drop, out.stat) == (True, "unavailable_drop")
    out, e2 = l7_model.park(e, self.seg(), self.NOW, 0, True)
    assert (out.drop, out.stat) == (False, "unavailable_bypass")
    assert e2.l7_rule == l7_abi.RULE_BYPASS

  def test_denied_and_its_replies(self):
    e = l7_abi.CtValue(l7_state=l7_abi.L7_DENY)
    out, _ = l7_model.park(e, self.seg(), self.NOW, self.NOW, False)
    assert (out.drop, out.stat) == (True, "deny_drop")
    out, _ = l7_model.reply(e, self.seg(), self.NOW)
    assert (out.drop, out.stat) == (True, "reply_deny_drop")
