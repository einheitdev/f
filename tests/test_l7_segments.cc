/// @file test_l7_segments.cc
/// @brief The segment builder for re-injection, the guard's resend and
/// the RST builder, both families (LAYER7_REDESIGN.md § 2.5, § 2.7,
/// § 2.9, § 11).

#include "f/l7/segments.h"

#include <gtest/gtest.h>

#include <array>
#include <string>
#include <vector>

#include "support/l7_builders.h"

namespace f::l7 {
namespace {

// Packets, records and their offsets are the subject here, so their
// numbers are literals.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

using testing::Bytes;
using testing::PacketSpec;

class Collect : public PacketSink {
 public:
  void Send(std::span<const uint8_t> packet) override {
    packets.emplace_back(packet.begin(), packet.end());
  }

  std::vector<Bytes> packets;
};

auto Get16(const Bytes& b, size_t at) -> uint16_t {
  return static_cast<uint16_t>((b[at] << 8) | b[at + 1]);
}

auto Get32(const Bytes& b, size_t at) -> uint32_t {
  return (uint32_t{b[at]} << 24) | (uint32_t{b[at + 1]} << 16) |
         (uint32_t{b[at + 2]} << 8) | b[at + 3];
}

auto Payload(const Bytes& packet) -> std::string {
  auto info = ReadHeader(packet).value();
  return {packet.begin() + static_cast<std::ptrdiff_t>(info.len), packet.end()};
}

auto Seq(const Bytes& packet) -> uint32_t {
  return Get32(packet, ReadHeader(packet).value().l3_len + 4);
}

auto Flags(const Bytes& packet) -> uint8_t {
  return packet[ReadHeader(packet).value().l3_len + 13];
}

auto Data(size_t n, char first = 'a') -> Bytes {
  Bytes b(n);
  for (size_t i = 0; i < n; ++i) {
    b[i] = static_cast<uint8_t>(first + (i % 26));
  }
  return b;
}

auto Spec4() -> PacketSpec {
  PacketSpec p;
  p.src = testing::V4(10, 0, 1, 2);
  p.dst = testing::V4(10, 0, 2, 1);
  p.tcp_options = {1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2};
  return p;
}

auto Spec6() -> PacketSpec {
  PacketSpec p;
  p.family = kFamilyIpv6;
  p.src = testing::V6(0xfd00, 2);
  p.dst = testing::V6(0xfd01, 1);
  p.tos = 0x28;
  p.flow_label = 0xabcde;
  p.ttl = 33;
  return p;
}

// One wire segment held and re-injected: the segment forwarding would
// deliver, field for field. Only the TTL and the checksums differ from
// the copy.
TEST(L7SegmentsTest, OneSegmentAsForwardingWouldDeliverIt) {
  PacketSpec spec = Spec4();
  spec.seq = 1001;
  spec.ack = 77;
  Bytes payload = Data(517);
  Bytes hdr = testing::Headers(spec, payload.size());
  Reassembler r(1001);
  r.Place(1001, payload, hdr, 0);
  Collect out;
  auto res = BuildSegments(r, {.from = 0, .to = r.Contiguous()}, out);
  ASSERT_EQ(res.error, BuildError::kNone);
  ASSERT_EQ(out.packets.size(), 1U);
  const Bytes& pkt = out.packets[0];
  EXPECT_TRUE(ChecksumsOk(pkt));
  Bytes expect = hdr;
  expect.insert(expect.end(), payload.begin(), payload.end());
  // TTL one less, checksums filled; nothing else.
  expect[8] = 63;
  for (size_t i = 0; i < expect.size(); ++i) {
    if (i == 10 || i == 11 || i == 20 + 16 || i == 20 + 17) {
      continue;
    }
    ASSERT_EQ(pkt[i], expect[i]) << "byte " << i;
  }
  EXPECT_EQ(res.packets, 1U);
  EXPECT_EQ(res.bytes, 517U);
  EXPECT_EQ(res.gaps, 0U);
}

// A GSO copy (tc sees those) goes out in its wire segments: cut at the
// GSO size, consecutive IP IDs, FIN and PSH only on the last, CWR only
// on the first.
TEST(L7SegmentsTest, CutAtTheGsoSize) {
  PacketSpec spec = Spec4();
  spec.seq = 1;
  spec.id = 0xfffe;
  spec.flags = 0x80 | 0x18 | 0x01;
  Bytes payload = Data(3000);
  Reassembler r(1);
  r.Place(1, payload, testing::Headers(spec, payload.size()), 1448);
  Collect out;
  BuildSegments(r, {.from = 0, .to = r.Contiguous()}, out);
  ASSERT_EQ(out.packets.size(), 3U);
  std::array<uint32_t, 3> seqs = {1, 1449, 2897};
  std::array<size_t, 3> lens = {1448, 1448, 104};
  std::array<uint16_t, 3> ids = {0xfffe, 0xffff, 0x0000};
  for (size_t i = 0; i < 3; ++i) {
    const Bytes& p = out.packets[i];
    EXPECT_TRUE(ChecksumsOk(p)) << i;
    EXPECT_EQ(Seq(p), seqs.at(i));
    EXPECT_EQ(Payload(p).size(), lens.at(i));
    EXPECT_EQ(Get16(p, 4), ids.at(i));
    EXPECT_EQ(Get16(p, 2), p.size());
    EXPECT_EQ(Flags(p) & 0x80, i == 0 ? 0x80 : 0) << i;
    EXPECT_EQ(Flags(p) & 0x09, i == 2 ? 0x09 : 0) << i;
    EXPECT_EQ(Flags(p) & 0x10, 0x10);
  }
  // An ID of 0 is left for the kernel to fill.
  spec.id = 0;
  Reassembler zero(1);
  zero.Place(1, payload, testing::Headers(spec, payload.size()), 1448);
  Collect z;
  BuildSegments(zero, {.from = 0, .to = zero.Contiguous()}, z);
  for (const auto& p : z.packets) {
    EXPECT_EQ(Get16(p, 4), 0);
  }
}

// Each byte from the first held segment covering it: a later copy of
// the same bytes (another ID, another ack) does not lend its headers,
// and the bytes are the buffer's.
TEST(L7SegmentsTest, EachByteFromTheFirstSegmentCoveringIt) {
  PacketSpec a = Spec4();
  a.id = 100;
  a.ack = 5000;
  PacketSpec b = Spec4();
  b.id = 200;
  b.ack = 6000;
  Reassembler r(0);
  // b covers [500, 1500) first; then a covers [0, 1000).
  r.Place(500, Data(1000, 'k'), testing::Headers(b, 1000), 0);
  r.Place(0, Data(1000, 'a'), testing::Headers(a, 1000), 0);
  Collect out;
  BuildSegments(r, {.from = 0, .to = r.Contiguous()}, out);
  // [0, 500) from a (b had not covered it); [500, 1500) from b.
  ASSERT_EQ(out.packets.size(), 2U);
  EXPECT_EQ(Seq(out.packets[0]), 0U);
  EXPECT_EQ(Payload(out.packets[0]).size(), 500U);
  EXPECT_EQ(Get16(out.packets[0], 4), 100);
  EXPECT_EQ(Get32(out.packets[0], 28), 5000U);
  EXPECT_EQ(Seq(out.packets[1]), 500U);
  EXPECT_EQ(Payload(out.packets[1]).size(), 1000U);
  EXPECT_EQ(Get16(out.packets[1], 4), 200);
  EXPECT_EQ(Get32(out.packets[1], 28), 6000U);
  // The bytes are the last copy's where they overlap (a's, [500, 1000)).
  auto bytes = r.Bytes();
  EXPECT_EQ(Payload(out.packets[1]),
            std::string(bytes.begin() + 500, bytes.begin() + 1500));
  // The piece that stops short of a's end is not a's last: no PSH.
  EXPECT_EQ(Flags(out.packets[0]) & 0x08, 0);
  EXPECT_EQ(Flags(out.packets[1]) & 0x08, 0x08);
}

// A released prefix was sent already: the rest goes out from where it
// ends, in the pieces the client's segment had.
TEST(L7SegmentsTest, FromTheFrozenEnd) {
  PacketSpec spec = Spec4();
  spec.id = 10;
  Reassembler r(0);
  r.Place(0, Data(2896), testing::Headers(spec, 2896), 1448);
  r.Freeze(1000);
  Collect out;
  BuildSegments(r, {.from = r.Frozen(), .to = r.Contiguous()}, out);
  ASSERT_EQ(out.packets.size(), 2U);
  EXPECT_EQ(Seq(out.packets[0]), 1000U);
  EXPECT_EQ(Payload(out.packets[0]).size(), 448U);
  EXPECT_EQ(Get16(out.packets[0], 4), 10);
  EXPECT_EQ(Seq(out.packets[1]), 1448U);
  EXPECT_EQ(Get16(out.packets[1], 4), 11);
}

TEST(L7SegmentsTest, Ipv6KeepsTheFlowLabelAndTrafficClass) {
  PacketSpec spec = Spec6();
  spec.seq = 0xfffffff0;
  Bytes payload = Data(2000);
  Reassembler r(0xfffffff0);
  r.Place(0xfffffff0, payload, testing::Headers(spec, payload.size()), 1200);
  Collect out;
  auto res = BuildSegments(r, {.from = 0, .to = r.Contiguous()}, out);
  ASSERT_EQ(res.error, BuildError::kNone);
  ASSERT_EQ(out.packets.size(), 2U);
  for (const auto& p : out.packets) {
    EXPECT_TRUE(ChecksumsOk(p));
    EXPECT_EQ(Get32(p, 0), (6U << 28) | (0x28U << 20) | 0xabcde);
    EXPECT_EQ(p[7], 32);
    EXPECT_EQ(Get16(p, 4), p.size() - 40);
  }
  // The sequence number wraps between them.
  EXPECT_EQ(Seq(out.packets[0]), 0xfffffff0U);
  EXPECT_EQ(Seq(out.packets[1]), 0xfffffff0U + 1200U);
}

TEST(L7SegmentsTest, Ipv4OptionsAreKept) {
  PacketSpec spec = Spec4();
  spec.ip_options = {0x94, 0x04, 0x00, 0x00};
  Bytes hdr = testing::Headers(spec, 10);
  Reassembler r(0);
  r.Place(0, Data(10), hdr, 0);
  Collect out;
  BuildSegments(r, {.from = 0, .to = 10}, out);
  ASSERT_EQ(out.packets.size(), 1U);
  EXPECT_EQ(out.packets[0][0], 0x46);
  EXPECT_EQ(out.packets[0][20], 0x94);
  EXPECT_TRUE(ChecksumsOk(out.packets[0]));
  EXPECT_EQ(Payload(out.packets[0]).size(), 10U);
}

TEST(L7SegmentsTest, TtlOfOneIsNotForwarded) {
  PacketSpec spec = Spec4();
  spec.ttl = 1;
  Reassembler r(0);
  r.Place(0, Data(10), testing::Headers(spec, 10), 0);
  Collect out;
  EXPECT_EQ(BuildSegments(r, {.from = 0, .to = 10}, out).error,
            BuildError::kTtlExpired);
  EXPECT_TRUE(out.packets.empty());
  spec = Spec6();
  spec.ttl = 1;
  Reassembler r6(0);
  r6.Place(0, Data(10), testing::Headers(spec, 10), 0);
  EXPECT_EQ(BuildSegments(r6, {.from = 0, .to = 10}, out).error,
            BuildError::kTtlExpired);
}

TEST(L7SegmentsTest, SynIsNeverSet) {
  PacketSpec spec = Spec4();
  spec.flags = 0x02;
  Reassembler r(0);
  r.Place(0, Data(10), testing::Headers(spec, 10), 0);
  Collect out;
  BuildSegments(r, {.from = 0, .to = 10}, out);
  EXPECT_EQ(Flags(out.packets.at(0)) & 0x02, 0);
}

TEST(L7SegmentsTest, BadHeadersAreRefused) {
  Reassembler r(0);
  Bytes udp = testing::Headers(Spec4(), 10);
  udp[9] = 17;
  r.Place(0, Data(10), udp, 0);
  Collect out;
  EXPECT_EQ(BuildSegments(r, {.from = 0, .to = 10}, out).error,
            BuildError::kHeader);
  EXPECT_FALSE(ReadHeader(Bytes{0x45}));
  Bytes frag = testing::Headers(Spec4(), 0);
  frag[6] = 0x20;
  EXPECT_FALSE(ReadHeader(frag));
  Bytes v6ext = testing::Headers(Spec6(), 0);
  v6ext[6] = 0;
  EXPECT_FALSE(ReadHeader(v6ext));
  Bytes doff = testing::Headers(Spec4(), 0);
  doff[20 + 12] = 0x40;
  EXPECT_FALSE(ReadHeader(doff));
}

// The guard's resend: a client retransmission of the decided range
// with other bytes goes on with the decided ones, in its own headers;
// its bytes past the range are its own.
TEST(L7SegmentsTest, GuardResendCarriesTheDecidedBytes) {
  Bytes decided = testing::Text("ALLOWED-HELLO");
  PacketSpec spec = Spec4();
  spec.seq = 5000 + 4;
  spec.id = 900;
  Bytes own = testing::Text("xxxxxxxxxTAIL");
  Bytes hdr = testing::Headers(spec, own.size());
  Collect out;
  auto res = BuildResend(5000, decided,
                         {.header = hdr, .seq = spec.seq, .payload = own}, out);
  ASSERT_EQ(res.error, BuildError::kNone);
  ASSERT_EQ(out.packets.size(), 1U);
  EXPECT_EQ(Seq(out.packets[0]), 5004U);
  EXPECT_EQ(Payload(out.packets[0]), "WED-HELLOTAIL");
  EXPECT_EQ(Get16(out.packets[0], 4), 900);
  EXPECT_TRUE(ChecksumsOk(out.packets[0]));
  // A copy that starts before the base sends from the base.
  Collect before;
  Bytes early = testing::Text("..abcd");
  BuildResend(5000, std::span<const uint8_t>(decided).first(4),
              {.header = hdr, .seq = 4998, .payload = early}, before);
  ASSERT_EQ(before.packets.size(), 1U);
  EXPECT_EQ(Seq(before.packets[0]), 5000U);
  EXPECT_EQ(Payload(before.packets[0]), "ALLO");
  // Cut at the copy's GSO size, from the copy's own start.
  Collect cut;
  Bytes long_own(3000, 'q');
  BuildResend(
      5000, decided,
      {.header = hdr, .seq = 5000, .payload = long_own, .gso_size = 1448}, cut);
  ASSERT_EQ(cut.packets.size(), 3U);
  EXPECT_EQ(Payload(cut.packets[0]).substr(0, 13), "ALLOWED-HELLO");
  EXPECT_EQ(Seq(cut.packets[2]), 5000U + 2896U);
  // Wholly before the base: nothing.
  Collect none;
  Bytes two = testing::Text("ab");
  BuildResend(5000, {}, {.header = hdr, .seq = 4990, .payload = two}, none);
  EXPECT_TRUE(none.packets.empty());
  // A header that is not one: refused, nothing sent.
  Collect bad;
  EXPECT_EQ(BuildResend(5000, decided,
                        {.header = std::span<const uint8_t>(hdr).first(30),
                         .seq = 5000,
                         .payload = two},
                        bad)
                .error,
            BuildError::kHeader);
  EXPECT_TRUE(bad.packets.empty());
}

TEST(L7SegmentsTest, RstIpv4) {
  Tuple t;
  t.family = kFamilyIpv4;
  t.saddr = testing::V4(10, 0, 1, 2);
  t.daddr = testing::V4(192, 0, 2, 7);
  t.sport = 40000;
  t.dport = 443;
  std::array<uint8_t, 60> buf{};
  size_t n = BuildRst(t, 0xdeadbeef, buf);
  ASSERT_EQ(n, 40U);
  Bytes p(buf.begin(), buf.begin() + 40);
  EXPECT_TRUE(ChecksumsOk(p));
  EXPECT_EQ(p[0], 0x45);
  EXPECT_EQ(p[8], 64);
  EXPECT_EQ(Get32(p, 12), 0x0a000102U);
  EXPECT_EQ(Get32(p, 16), 0xc0000207U);
  EXPECT_EQ(Get16(p, 20), 40000);
  EXPECT_EQ(Get16(p, 22), 443);
  EXPECT_EQ(Get32(p, 24), 0xdeadbeefU);
  EXPECT_EQ(p[33], 0x04);
  EXPECT_EQ(BuildRst(t, 1, std::span<uint8_t>(buf.data(), 39)), 0U);
  t.family = 5;
  EXPECT_EQ(BuildRst(t, 1, buf), 0U);
}

TEST(L7SegmentsTest, RstIpv6) {
  Tuple t;
  t.family = kFamilyIpv6;
  t.saddr = testing::V6(0xfd00, 2);
  t.daddr = testing::V6(0x2001, 9);
  t.sport = 1;
  t.dport = 2;
  std::array<uint8_t, 60> buf{};
  ASSERT_EQ(BuildRst(t, 7, buf), 60U);
  Bytes p(buf.begin(), buf.end());
  EXPECT_TRUE(ChecksumsOk(p));
  EXPECT_EQ(Get32(p, 0), 6U << 28);
  EXPECT_EQ(Get16(p, 4), 20);
  EXPECT_EQ(p[7], 64);
  EXPECT_EQ(p[8], 0xfd);
  EXPECT_EQ(p[23], 2);
  EXPECT_EQ(p[24], 0x20);
  EXPECT_EQ(p[39], 9);
  EXPECT_EQ(Get32(p, 44), 7U);
}

// Deny: to the server from the routing view at the first data byte,
// and past the frozen prefix; to the client from the tuple it sent to
// (behind a port forward, not the routing view), at its own ack.
TEST(L7SegmentsTest, DenyRsts) {
  DenyRsts d;
  d.key.family = kFamilyIpv4;
  d.key.saddr = testing::V4(198, 51, 100, 9);
  d.key.daddr = testing::V4(192, 168, 1, 10);
  d.key.sport = 50000;
  d.key.dport = 8443;
  d.wire = d.key;
  d.wire.daddr = testing::V4(203, 0, 113, 1);
  d.wire.dport = 443;
  d.base = 0xfffffff0;
  d.frozen = 0x20;
  d.client_ack = 4242;
  Collect out;
  auto res = BuildDenyRsts(d, out);
  ASSERT_EQ(res.packets, 3U);
  ASSERT_EQ(out.packets.size(), 3U);
  for (const auto& p : out.packets) {
    EXPECT_TRUE(ChecksumsOk(p));
  }
  EXPECT_EQ(Get32(out.packets[0], 16), 0xc0a8010aU);
  EXPECT_EQ(Seq(out.packets[0]), 0xfffffff0U);
  EXPECT_EQ(Seq(out.packets[1]), 0x10U);
  const Bytes& c = out.packets[2];
  EXPECT_EQ(Get32(c, 12), 0xcb007101U);
  EXPECT_EQ(Get32(c, 16), 0xc6336409U);
  EXPECT_EQ(Get16(c, 20), 443);
  EXPECT_EQ(Get16(c, 22), 50000);
  EXPECT_EQ(Seq(c), 4242U);
  // Nothing sent before the verdict: one RST to the server.
  d.frozen = 0;
  Collect two;
  BuildDenyRsts(d, two);
  EXPECT_EQ(two.packets.size(), 2U);
}

TEST(L7SegmentsTest, SeqAndAckOfAHeader) {
  PacketSpec spec = Spec6();
  spec.seq = 123;
  spec.ack = 456;
  Bytes hdr = testing::Headers(spec, 0);
  EXPECT_EQ(SeqOf(hdr), 123U);
  EXPECT_EQ(AckOf(hdr), 456U);
  EXPECT_FALSE(SeqOf(Bytes{}));
}

TEST(L7SegmentsTest, InternetChecksum) {
  // RFC 1071 § 3's example.
  Bytes b = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
  EXPECT_EQ(InternetChecksum(b), static_cast<uint16_t>(~0xddf2 & 0xffff));
  EXPECT_EQ(BuildErrorName(BuildError::kTtlExpired), "ttl-expired");
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
