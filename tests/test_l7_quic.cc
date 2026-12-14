/// @file test_l7_quic.cc
/// @brief f-l7's QUIC Initial reader against RFC 9001's and RFC 9369's
/// test vectors, real clients' captured Initials, and named cases.
///
/// The vectors (`tests/data/l7/quic/`, taken from the RFCs' Appendix A
/// by hand) hold the key derivation, the header protection and the
/// AEAD to the published values. The captures (`tests/fuzz/corpus/
/// quic/`, tests/fuzz/capture_quic.py) are Chrome's and Chromium's
/// post-quantum hellos over two Initials with chaos protection (CRYPTO
/// frames split and shuffled), curl's and OpenSSL's, and aioquic's in
/// QUIC v1 and v2. The named cases change one thing each: the order of
/// the Initials, a conflicting retransmission, another connection,
/// a bad tag, a frame no Initial carries, the bounds.

#include "f/l7/quic.h"

#include <gtest/gtest.h>

#include <chrono>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "f/l7/bounds.h"
#include "support/l7_builders.h"
#include "support/quic_seal.h"

namespace f::l7::quic {
namespace {

// Vectors, offsets and frame bytes are the subject here.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

using testing::CryptoFrameOf;
using testing::InitialSpec;
using testing::QuicBytes;
using testing::SealInitial;
using testing::Unframe;

auto ReadFile(const std::string& path) -> QuicBytes {
  std::ifstream in(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(in),
          std::istreambuf_iterator<char>()};
}

auto Data(const std::string& name) -> QuicBytes {
  return ReadFile(std::string(F_SOURCE_DIR) + "/tests/data/l7/quic/" + name);
}

/// A capture's datagrams (its mode byte dropped).
auto Capture(const std::string& name) -> std::vector<QuicBytes> {
  auto b = ReadFile(std::string(F_SOURCE_DIR) + "/tests/fuzz/corpus/quic/" +
                    name);
  if (b.empty()) {
    return {};
  }
  return Unframe(std::span<const uint8_t>(b).subspan(1));
}

auto Hex(std::span<const uint8_t> b) -> std::string {
  std::string out;
  for (uint8_t c : b) {
    constexpr const char* kDigits = "0123456789abcdef";
    out += kDigits[c >> 4];
    out += kDigits[c & 0xf];
  }
  return out;
}

/// The handshake message of a typical hello: what CRYPTO carries.
auto HelloMessage(std::string_view sni = "www.example.com") -> QuicBytes {
  auto records = testing::TypicalHello(sni);
  return {records.begin() + 5, records.end()};
}

/// The message cut into `n` Initials of about equal shares.
auto Initials(const QuicBytes& msg, size_t n, InitialSpec spec = {})
    -> std::vector<QuicBytes> {
  std::vector<QuicBytes> out;
  for (size_t k = 0; k < n; ++k) {
    size_t s = msg.size() * k / n;
    size_t e = msg.size() * (k + 1) / n;
    spec.pn = static_cast<uint32_t>(k);
    out.push_back(SealInitial(
        spec, CryptoFrameOf(s, std::span<const uint8_t>(msg).subspan(
                                   s, e - s))));
  }
  return out;
}

TEST(L7QuicTest, KeysAreRfc9001s) {
  QuicBytes dcid = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
  auto c = DeriveInitialKeys(kVersion1, dcid, Side::kClient);
  ASSERT_TRUE(c);
  EXPECT_EQ(Hex(c->key), "1f369613dd76d5467730efcbe3b1a22d");
  EXPECT_EQ(Hex(c->iv), "fa044b2f42a3fd3b46fb255c");
  EXPECT_EQ(Hex(c->hp), "9f50449e04a0e810283a1e9933adedd2");
  auto s = DeriveInitialKeys(kVersion1, dcid, Side::kServer);
  ASSERT_TRUE(s);
  EXPECT_EQ(Hex(s->key), "cf3a5331653c364c88f0f379b6067e37");
  EXPECT_EQ(Hex(s->iv), "0ac1493ca1905853b0bba03e");
  EXPECT_EQ(Hex(s->hp), "c206b8d9b9f0f37644430b490eeaa314");
}

TEST(L7QuicTest, KeysAreRfc9369s) {
  QuicBytes dcid = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
  auto c = DeriveInitialKeys(kVersion2, dcid, Side::kClient);
  ASSERT_TRUE(c);
  EXPECT_EQ(Hex(c->key), "8b1a0bc121284290a29e0971b5cd045d");
  EXPECT_EQ(Hex(c->iv), "91f73e2351d8fa91660e909f");
  EXPECT_EQ(Hex(c->hp), "45b95e15235d6f45a6b19cbcb0294ba9");
  auto s = DeriveInitialKeys(kVersion2, dcid, Side::kServer);
  ASSERT_TRUE(s);
  EXPECT_EQ(Hex(s->key), "82db637861d55e1d011f19ea71d5d2a7");
  EXPECT_EQ(Hex(s->iv), "dd13c276499c0249d3310652");
  EXPECT_EQ(Hex(s->hp), "edf6d05c83121201b436e16877593c3a");
}

TEST(L7QuicTest, NoKeysForAnotherVersionOrALongCid) {
  EXPECT_FALSE(DeriveInitialKeys(0xff00001d, QuicBytes(8, 1)));
  EXPECT_FALSE(DeriveInitialKeys(kVersion1, QuicBytes(21, 1)));
  EXPECT_TRUE(DeriveInitialKeys(kVersion1, QuicBytes{}));
}

/// RFC 9001 A.2 and RFC 9369 A.2: the published packet opens, and its
/// frames are the published CRYPTO frame and PADDING.
void CheckVector(const std::string& rfc, uint32_t version) {
  auto packet = Data(rfc + "_client_initial.bin");
  auto crypto = Data(rfc + "_client_crypto_frame.bin");
  ASSERT_EQ(packet.size(), 1200U);
  auto [h, e] = ReadLongHeader(packet);
  ASSERT_EQ(e, QuicError::kNone);
  EXPECT_EQ(h.type, PacketType::kInitial);
  EXPECT_EQ(h.version, version);
  EXPECT_EQ(Hex(h.dcid), "8394c8f03e515708");
  EXPECT_TRUE(h.scid.empty());
  EXPECT_TRUE(h.token.empty());
  EXPECT_EQ(h.end, 1200U);
  auto keys = DeriveInitialKeys(version, h.dcid);
  std::vector<uint8_t> buf(kDatagramMax);
  auto [opened, oe] = OpenInitial(packet, h, *keys, buf);
  ASSERT_EQ(oe, QuicError::kNone) << QuicErrorName(oe);
  EXPECT_EQ(opened.packet_number, 2U);
  ASSERT_EQ(opened.frames.size(), 1162U);
  EXPECT_EQ(Hex(opened.frames.first(crypto.size())), Hex(crypto));
  std::vector<CryptoFrame> frames;
  ASSERT_EQ(ReadFrames(opened.frames, &frames), QuicError::kNone);
  ASSERT_EQ(frames.size(), 1U);
  EXPECT_EQ(frames[0].offset, 0U);
  EXPECT_EQ(frames[0].data.size(), 241U);
  InitialReader r;
  EXPECT_EQ(r.Add(packet), DatagramKind::kInitial);
  ASSERT_EQ(r.Status(), HelloStatus::kHello);
  EXPECT_EQ(r.Version(), version);
  EXPECT_EQ(r.Tls().hello.sni, "example.com");
  EXPECT_EQ(r.Tls().hello.alpn, (std::vector<std::string>{"alpn"}));
  EXPECT_EQ(r.Tls().hello.length, 241U);
  // One byte of the tag changed: it does not open.
  packet.back() ^= 1;
  EXPECT_EQ(OpenInitial(packet, h, *keys, buf).second, QuicError::kDecrypt);
  InitialReader bad;
  EXPECT_EQ(bad.Add(packet), DatagramKind::kMalformed);
  EXPECT_EQ(bad.Status(), HelloStatus::kMalformed);
  EXPECT_EQ(bad.Error(), QuicError::kDecrypt);
}

TEST(L7QuicTest, Rfc9001ClientInitial) { CheckVector("rfc9001", kVersion1); }

TEST(L7QuicTest, Rfc9369ClientInitial) { CheckVector("rfc9369", kVersion2); }

struct Captured {
  std::string file;
  std::string sni;
  uint32_t version;
  size_t needed;
};

TEST(L7QuicTest, RealClients) {
  const std::vector<Captured> cases = {
      {"chrome-h3-1.bin", "chrome.example.test", kVersion1, 2},
      {"chromium-h3-1.bin", "chromium.example.test", kVersion1, 2},
      {"curl-openssl-h3-1.bin", "curl.example.test", kVersion1, 2},
      {"curl-openssl-h3-v6-1.bin", "curl6.example.test", kVersion1, 2},
      {"curl-openssl-h3-x25519-1.bin", "curl.example.test", kVersion1, 1},
      {"openssl-quic-1.bin", "openssl.example.test", kVersion1, 2},
      {"aioquic-v1-1.bin", "aioquic.example.test", kVersion1, 2},
      {"aioquic-v2-1.bin", "aioquic.example.test", kVersion2, 2},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.file);
    auto datagrams = Capture(c.file);
    ASSERT_GE(datagrams.size(), c.needed);
    InitialReader r;
    for (size_t i = 0; i < c.needed; ++i) {
      EXPECT_FALSE(r.Done());
      EXPECT_EQ(r.Add(datagrams[i]), DatagramKind::kInitial);
    }
    ASSERT_EQ(r.Status(), HelloStatus::kHello) << QuicErrorName(r.Error());
    EXPECT_EQ(r.Version(), c.version);
    EXPECT_EQ(r.Tls().hello.sni, c.sni);
    EXPECT_EQ(r.Tls().hello.alpn, (std::vector<std::string>{"h3"}));
    // The client's retransmissions carry the same bytes: they agree.
    for (size_t i = c.needed; i < datagrams.size(); ++i) {
      EXPECT_EQ(r.Add(datagrams[i]), DatagramKind::kInitial);
    }
    EXPECT_EQ(r.Status(), HelloStatus::kHello);
  }
}

TEST(L7QuicTest, ChromesInitialsInEitherOrder) {
  auto datagrams = Capture("chrome-h3-1.bin");
  ASSERT_GE(datagrams.size(), 2U);
  InitialReader r;
  EXPECT_EQ(r.Add(datagrams[1]), DatagramKind::kInitial);
  EXPECT_EQ(r.Status(), HelloStatus::kNeedMore);
  EXPECT_EQ(r.Add(datagrams[0]), DatagramKind::kInitial);
  ASSERT_EQ(r.Status(), HelloStatus::kHello);
  EXPECT_EQ(r.Tls().hello.sni, "chrome.example.test");
}

TEST(L7QuicTest, AHelloOverFourInitialsOutOfOrder) {
  auto msg = HelloMessage("four.example.com");
  auto ds = Initials(msg, 4);
  InitialReader r;
  for (size_t i : {3, 1, 0}) {
    EXPECT_EQ(r.Add(ds[i]), DatagramKind::kInitial);
    EXPECT_EQ(r.Status(), HelloStatus::kNeedMore);
  }
  EXPECT_EQ(r.Add(ds[2]), DatagramKind::kInitial);
  ASSERT_EQ(r.Status(), HelloStatus::kHello);
  EXPECT_EQ(r.Tls().hello.sni, "four.example.com");
  EXPECT_EQ(r.Datagrams(), 4U);
}

TEST(L7QuicTest, ChaosSplitFramesInOnePacket) {
  auto msg = HelloMessage("chaos.example.com");
  QuicBytes frames = {0x01};
  std::span<const uint8_t> m(msg);
  size_t a = msg.size() / 3;
  size_t b = 2 * msg.size() / 3;
  for (auto [s, e] : {std::pair{b, msg.size()}, std::pair{size_t{0}, a},
                      std::pair{a, b}}) {
    auto f = CryptoFrameOf(s, m.subspan(s, e - s));
    frames.insert(frames.end(), f.begin(), f.end());
    frames.insert(frames.end(), {0x00, 0x01});
  }
  InitialReader r;
  EXPECT_EQ(r.Add(SealInitial({}, frames)), DatagramKind::kInitial);
  ASSERT_EQ(r.Status(), HelloStatus::kHello);
  EXPECT_EQ(r.Tls().hello.sni, "chaos.example.com");
}

TEST(L7QuicTest, AConflictingInitialIsNotTaken) {
  auto good = HelloMessage("good.example.com");
  auto evil = HelloMessage("evil.example.com");
  ASSERT_EQ(good.size(), evil.size());
  // Whole hellos in one Initial each: the same offsets, other bytes.
  auto g = Initials(good, 1);
  auto e = Initials(evil, 1);
  InitialReader r;
  EXPECT_EQ(r.Add(g[0]), DatagramKind::kInitial);
  ASSERT_EQ(r.Status(), HelloStatus::kHello);
  EXPECT_EQ(r.Tls().hello.sni, "good.example.com");
  // A second hello on the decided connection: not taken, and checks as
  // a conflict whenever it comes.
  EXPECT_EQ(r.Add(e[0]), DatagramKind::kConflict);
  EXPECT_EQ(r.Check(e[0]), DatagramKind::kConflict);
  EXPECT_EQ(r.Check(g[0]), DatagramKind::kInitial);
  EXPECT_EQ(r.Tls().hello.sni, "good.example.com");
}

TEST(L7QuicTest, EachByteFromTheFirstInitialThatBroughtIt) {
  // Halves of two hellos: what was placed first is what is read, and
  // the half that disagrees with it is a conflict, never sent on. The
  // server then gets exactly the bytes read.
  auto good = HelloMessage("good.example.com");
  auto evil = HelloMessage("evil.example.com");
  auto g = Initials(good, 2);
  auto e = Initials(evil, 2);
  InitialReader r;
  EXPECT_EQ(r.Add(g[0]), DatagramKind::kInitial);
  EXPECT_EQ(r.Add(e[1]), DatagramKind::kInitial);
  ASSERT_EQ(r.Status(), HelloStatus::kHello);
  EXPECT_EQ(r.Tls().hello.sni, "evil.example.com");
  EXPECT_EQ(r.Add(g[1]), DatagramKind::kConflict);
}

TEST(L7QuicTest, TwoFramesOfOnePacketThatDisagree) {
  // The same offsets twice in one Initial, other bytes: nothing of it
  // is placed, and it is never sent on.
  auto good = HelloMessage("good.example.com");
  auto evil = HelloMessage("evil.example.com");
  QuicBytes frames = CryptoFrameOf(0, good);
  auto second = CryptoFrameOf(0, evil);
  frames.insert(frames.end(), second.begin(), second.end());
  InitialReader r;
  EXPECT_EQ(r.Add(SealInitial({}, frames)), DatagramKind::kConflict);
  EXPECT_EQ(r.Status(), HelloStatus::kNeedMore);
  EXPECT_EQ(r.Stream().Contiguous(), 0U);
}

TEST(L7QuicTest, AnotherConnectionsInitialIsForeign) {
  auto msg = HelloMessage();
  auto ds = Initials(msg, 2);
  InitialSpec other;
  other.dcid = {9, 9, 9, 9, 9, 9, 9, 9};
  auto foreign = Initials(msg, 1, other);
  InitialReader r;
  EXPECT_EQ(r.Add(ds[0]), DatagramKind::kInitial);
  EXPECT_EQ(r.Add(foreign[0]), DatagramKind::kForeign);
  EXPECT_EQ(r.Status(), HelloStatus::kNeedMore);
  EXPECT_EQ(r.Add(ds[1]), DatagramKind::kInitial);
  EXPECT_EQ(r.Status(), HelloStatus::kHello);
}

TEST(L7QuicTest, ATokenAfterRetry) {
  InitialSpec spec;
  spec.token = QuicBytes(40, 0x7a);
  spec.dcid = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99};
  auto ds = Initials(HelloMessage("retry.example.com"), 1, spec);
  auto [h, e] = ReadLongHeader(ds[0]);
  ASSERT_EQ(e, QuicError::kNone);
  EXPECT_EQ(h.token.size(), 40U);
  InitialReader r;
  EXPECT_EQ(r.Add(ds[0]), DatagramKind::kInitial);
  ASSERT_EQ(r.Status(), HelloStatus::kHello);
  EXPECT_EQ(r.Tls().hello.sni, "retry.example.com");
}

TEST(L7QuicTest, NotQuicThatCanBeRead) {
  // A short header packet: a flow that moved here (migration).
  InitialReader shorthdr;
  EXPECT_EQ(shorthdr.Add(QuicBytes(1200, 0x41)), DatagramKind::kOther);
  EXPECT_EQ(shorthdr.Status(), HelloStatus::kNotQuic);
  // Another version's long header.
  auto other = SealInitial({}, CryptoFrameOf(0, HelloMessage()));
  other[1] = 0xff;
  InitialReader version;
  EXPECT_EQ(version.Add(other), DatagramKind::kOther);
  EXPECT_EQ(version.Status(), HelloStatus::kNotQuic);
  // Its version is read all the same (`quic.version == other`).
  EXPECT_EQ(version.Version(), 0xff000001U);
  EXPECT_EQ(shorthdr.Version(), 0U);
  // DNS, say: a byte that is not a long header.
  InitialReader dns;
  dns.Add(QuicBytes{0x12, 0x34, 0x01, 0x00});
  EXPECT_EQ(dns.Status(), HelloStatus::kNotQuic);
  // Nothing.
  InitialReader empty;
  EXPECT_EQ(empty.Add(QuicBytes{}), DatagramKind::kMalformed);
  EXPECT_EQ(empty.Status(), HelloStatus::kNotQuic);
}

TEST(L7QuicTest, ZeroRttBeforeTheInitialWaits) {
  auto initial = Initials(HelloMessage("late.example.com"), 1)[0];
  QuicBytes zero_rtt = initial;
  // A 0-RTT packet type of v1 (0b01) in the same shape.
  zero_rtt[0] = static_cast<uint8_t>((zero_rtt[0] & 0xcf) | 0x10);
  InitialReader r;
  EXPECT_EQ(r.Add(zero_rtt), DatagramKind::kOther);
  EXPECT_EQ(r.Status(), HelloStatus::kNeedMore);
  EXPECT_EQ(r.Add(initial), DatagramKind::kInitial);
  EXPECT_EQ(r.Status(), HelloStatus::kHello);
}

TEST(L7QuicTest, CoalescedPacketsAreWalkedPast) {
  InitialSpec spec;
  spec.pad_to = 0;
  auto initial = SealInitial(spec, CryptoFrameOf(0, HelloMessage()));
  // A Handshake packet after it (v1 type 0b10), Length 20, then junk
  // zeros a server would ignore.
  QuicBytes handshake = {0xe0, 0, 0, 0, 1, 8, 0x83, 0x94, 0xc8, 0xf0,
                         0x3e, 0x51, 0x57, 0x08, 0, 20};
  handshake.resize(handshake.size() + 20, 0xaa);
  QuicBytes datagram = initial;
  datagram.insert(datagram.end(), handshake.begin(), handshake.end());
  datagram.resize(1200, 0);
  InitialReader r;
  EXPECT_EQ(r.Add(datagram), DatagramKind::kInitial);
  EXPECT_EQ(r.Status(), HelloStatus::kHello);
}

TEST(L7QuicTest, AFrameNoInitialCarries) {
  // A STREAM frame (0x08) in an Initial is a protocol violation.
  QuicBytes frames = CryptoFrameOf(0, HelloMessage());
  frames.insert(frames.end(), {0x08, 0x00, 0x01, 0x61});
  InitialReader r;
  EXPECT_EQ(r.Add(SealInitial({}, frames)), DatagramKind::kMalformed);
  EXPECT_EQ(r.Status(), HelloStatus::kMalformed);
  EXPECT_EQ(r.Error(), QuicError::kBadFrame);
}

TEST(L7QuicTest, FramesAnInitialMayCarry) {
  QuicBytes f = {0x00, 0x01};
  // ACK: largest 5, delay 0, one more range, first range 1, gap 0, 1.
  f.insert(f.end(), {0x02, 0x05, 0x00, 0x01, 0x01, 0x00, 0x01});
  // ACK_ECN with three counts.
  f.insert(f.end(), {0x03, 0x05, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03});
  // CONNECTION_CLOSE with a 3-byte reason.
  f.insert(f.end(), {0x1c, 0x0a, 0x06, 0x03, 'b', 'y', 'e'});
  auto c = CryptoFrameOf(7, QuicBytes{1, 2, 3});
  f.insert(f.end(), c.begin(), c.end());
  std::vector<CryptoFrame> out;
  ASSERT_EQ(ReadFrames(f, &out), QuicError::kNone);
  ASSERT_EQ(out.size(), 1U);
  EXPECT_EQ(out[0].offset, 7U);
  EXPECT_EQ(out[0].data.size(), 3U);
  // Each cut short is a bad frame.
  for (size_t n : {3UL, 12UL, 20UL, 27UL, f.size() - 1}) {
    std::vector<CryptoFrame> o;
    EXPECT_EQ(ReadFrames(std::span<const uint8_t>(f).first(n), &o),
              QuicError::kBadFrame)
        << n;
  }
  // An ACK whose range count the bytes cannot hold.
  QuicBytes huge = {0x02, 0x05, 0x00, 0x80, 0xff, 0xff, 0xff, 0x00};
  std::vector<CryptoFrame> o;
  EXPECT_EQ(ReadFrames(huge, &o), QuicError::kBadFrame);
}

TEST(L7QuicTest, CryptoPastTheBound) {
  QuicBytes frames = CryptoFrameOf(kQuicCryptoMax - 2, QuicBytes{1, 2, 3});
  InitialReader r;
  EXPECT_EQ(r.Add(SealInitial({}, frames)), DatagramKind::kInitial);
  EXPECT_EQ(r.Status(), HelloStatus::kMalformed);
  EXPECT_EQ(r.Error(), QuicError::kCryptoTooLong);
}

TEST(L7QuicTest, AHelloThatNeverEnds) {
  auto msg = HelloMessage();
  auto ds = Initials(msg, 2);
  InitialReader r;
  r.Add(ds[0]);
  EXPECT_FALSE(r.Done());
  r.Finish();
  EXPECT_EQ(r.Status(), HelloStatus::kMalformed);
  // A flow that never sent an Initial is not QUIC that can be read.
  InitialReader none;
  none.Finish();
  EXPECT_EQ(none.Status(), HelloStatus::kNotQuic);
}

TEST(L7QuicTest, NotAClientHello) {
  // A ServerHello (type 2) in a client's CRYPTO: malformed.
  QuicBytes msg = HelloMessage();
  msg[0] = 2;
  InitialReader r;
  r.Add(SealInitial({}, CryptoFrameOf(0, msg)));
  EXPECT_EQ(r.Status(), HelloStatus::kMalformed);
  EXPECT_EQ(r.Tls().error, TlsError::kNotClientHello);
}

TEST(L7QuicTest, BadHeaders) {
  auto p = SealInitial({}, CryptoFrameOf(0, HelloMessage()));
  QuicBytes cid = p;
  cid[5] = 21;
  EXPECT_EQ(ReadLongHeader(cid).second, QuicError::kBadCid);
  EXPECT_EQ(ReadLongHeader(std::span<const uint8_t>(p).first(4)).second,
            QuicError::kShort);
  QuicBytes length = p;
  // The Length field, two bytes after the empty token's: past the end.
  size_t at = 6 + 8 + 1 + 4 + 1;
  length[at] = 0x7f;
  EXPECT_EQ(ReadLongHeader(length).second, QuicError::kBadLength);
  InitialSpec tiny;
  tiny.pad_to = 0;
  tiny.pn_len = 1;
  auto small = SealInitial(tiny, QuicBytes{0x01});
  auto [h, e] = ReadLongHeader(small);
  ASSERT_EQ(e, QuicError::kNone);
  std::vector<uint8_t> buf(kDatagramMax);
  auto keys = DeriveInitialKeys(kVersion1, h.dcid);
  // A packet of 3 + 16 bytes past its number: one short of a sample.
  EXPECT_EQ(OpenInitial(std::span<const uint8_t>(small).first(h.end - 1),
                        {.version = h.version,
                         .type = h.type,
                         .pn_offset = h.pn_offset,
                         .end = h.end - 1},
                        *keys, buf)
                .second,
            QuicError::kNoSample);
}

TEST(L7QuicTest, Varints) {
  QuicBytes b = {0x25, 0x7b, 0xbd, 0x9d, 0x7f, 0x3e, 0x7d,
                 0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c};
  size_t at = 0;
  EXPECT_EQ(ReadVarint(b, &at), 37U);
  EXPECT_EQ(ReadVarint(b, &at), 15293U);
  EXPECT_EQ(ReadVarint(b, &at), 494878333U);
  EXPECT_EQ(ReadVarint(b, &at), 151288809941952652ULL);
  EXPECT_EQ(at, b.size());
  EXPECT_FALSE(ReadVarint(b, &at));
  size_t cut = 0;
  EXPECT_FALSE(ReadVarint(std::span<const uint8_t>(b).first(2), &(cut = 1)));
}

TEST(L7QuicTest, TheMessageParserKeepsThePrefixProperty) {
  auto msg = HelloMessage("prefix.example.com");
  for (size_t n = 0; n < msg.size(); ++n) {
    ASSERT_EQ(ParseClientHelloMessage(std::span<const uint8_t>(msg).first(n))
                  .status,
              TlsStatus::kNeedMore)
        << n;
  }
  auto r = ParseClientHelloMessage(msg);
  ASSERT_EQ(r.status, TlsStatus::kHello);
  EXPECT_EQ(r.hello.sni, "prefix.example.com");
  EXPECT_EQ(r.hello.records, 0U);
  EXPECT_EQ(r.hello.length, msg.size());
}

/// The cost § 4 and § 9 ask for: one flow's keys and the decryption of
/// a 1,200-byte Initial, and a two-Initial post-quantum hello read
/// whole, per flow, on this machine. Printed, and bounded loosely so a
/// regression by an order of magnitude fails.
TEST(L7QuicTest, CostPerFlow) {
  auto chrome = Capture("chrome-h3-1.bin");
  ASSERT_GE(chrome.size(), 2U);
  auto packet = Data("rfc9001_client_initial.bin");
  constexpr int kRounds = 2000;
  using Clock = std::chrono::steady_clock;
  // The library's first use fetches its algorithms (f-l7 does this
  // before its seccomp filter): not a flow's cost.
  ASSERT_TRUE(Warm());
  auto t0 = Clock::now();
  size_t ok = 0;
  for (int i = 0; i < kRounds; ++i) {
    InitialReader r;
    r.Add(packet);
    ok += r.Status() == HelloStatus::kHello ? 1 : 0;
  }
  auto t1 = Clock::now();
  for (int i = 0; i < kRounds; ++i) {
    InitialReader r;
    r.Add(chrome[0]);
    r.Add(chrome[1]);
    ok += r.Status() == HelloStatus::kHello ? 1 : 0;
  }
  auto t2 = Clock::now();
  auto keys_t0 = Clock::now();
  QuicBytes dcid(8, 3);
  for (int i = 0; i < kRounds; ++i) {
    dcid[0] = static_cast<uint8_t>(i);
    ok += DeriveInitialKeys(kVersion1, dcid) ? 1 : 0;
  }
  auto keys_t1 = Clock::now();
  EXPECT_EQ(ok, 3U * kRounds);
  auto us = [](auto d) {
    return std::chrono::duration<double, std::micro>(d).count() / kRounds;
  };
  std::cout << "quic cost: keys " << us(keys_t1 - keys_t0)
            << " us; one Initial (keys, open, parse) " << us(t1 - t0)
            << " us; Chrome's two-Initial hello " << us(t2 - t1)
            << " us per flow\n";
  EXPECT_LT(us(t2 - t1), 500.0);
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7::quic
