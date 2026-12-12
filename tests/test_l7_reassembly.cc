/// @file test_l7_reassembly.cc
/// @brief f-l7's reassembler: placement against the base, overlaps,
/// duplicates, frozen bytes, the sequence wrap, GSO shapes, the bound.

#include "f/l7/reassembly.h"

#include <gtest/gtest.h>

#include <string>
#include <string_view>

#include "f/l7/bounds.h"
#include "support/l7_builders.h"

namespace f::l7 {
namespace {

// Packets, records and their offsets are the subject here, so their
// numbers are literals.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

using testing::Bytes;

auto B(std::string_view s) -> Bytes {
  return {s.begin(), s.end()};
}

auto Str(std::span<const uint8_t> s) -> std::string {
  return {s.begin(), s.end()};
}

// A 40-byte IPv4 + TCP header, its sequence number irrelevant here.
auto Hdr(uint8_t tag = 0) -> Bytes {
  testing::PacketSpec p;
  p.id = tag;
  return testing::Headers(p, 0);
}

TEST(L7ReassemblyTest, InOrder) {
  Reassembler r(1000);
  auto p = r.Place(1000, B("hello "), Hdr(), 0);
  EXPECT_EQ(p.status, PlaceStatus::kPlaced);
  EXPECT_EQ(p.new_bytes, 6U);
  EXPECT_TRUE(p.grew);
  r.Place(1006, B("world"), Hdr(), 0);
  EXPECT_EQ(Str(r.Prefix()), "hello world");
  EXPECT_EQ(r.Contiguous(), 11U);
  EXPECT_EQ(r.Top(), 11U);
  EXPECT_EQ(r.Segments().size(), 2U);
}

TEST(L7ReassemblyTest, OutOfOrderFillsTheGap) {
  Reassembler r(5);
  auto later = r.Place(10, B("world"), Hdr(), 0);
  EXPECT_FALSE(later.grew);
  EXPECT_EQ(r.Contiguous(), 0U);
  EXPECT_EQ(r.Top(), 10U);
  EXPECT_FALSE(r.Has(0));
  EXPECT_TRUE(r.Has(5));
  auto first = r.Place(5, B("hello"), Hdr(), 0);
  EXPECT_TRUE(first.grew);
  EXPECT_EQ(Str(r.Prefix()), "helloworld");
}

TEST(L7ReassemblyTest, DuplicatesAndOverlaps) {
  Reassembler r(0);
  r.Place(0, B("abcdef"), Hdr(), 0);
  auto dup = r.Place(0, B("abcdef"), Hdr(), 0);
  EXPECT_EQ(dup.new_bytes, 0U);
  EXPECT_EQ(dup.overwritten, 0U);
  EXPECT_FALSE(dup.Changed());
  // No new bytes: no new shape.
  EXPECT_EQ(r.Segments().size(), 1U);
  // A later copy of a byte overwrites an earlier one.
  auto over = r.Place(3, B("XYZgh"), Hdr(), 0);
  EXPECT_EQ(over.new_bytes, 2U);
  EXPECT_EQ(over.overwritten, 3U);
  EXPECT_TRUE(over.Changed());
  EXPECT_EQ(Str(r.Prefix()), "abcXYZgh");
  EXPECT_EQ(r.Segments().size(), 2U);
}

TEST(L7ReassemblyTest, FrozenBytesAreNeverOverwritten) {
  Reassembler r(100);
  r.Place(100, B("allowed.example"), Hdr(), 0);
  r.Freeze(7);
  EXPECT_EQ(r.Frozen(), 7U);
  auto p = r.Place(100, B("denied!.EXAMPLE"), Hdr(), 0);
  EXPECT_EQ(p.frozen_from, 0U);
  EXPECT_EQ(p.frozen_hits, 7U);
  EXPECT_EQ(p.overwritten, 7U);
  EXPECT_EQ(Str(r.Prefix()), "allowed.EXAMPLE");
  // Freezing never shrinks, and never past the contiguous prefix.
  r.Freeze(3);
  EXPECT_EQ(r.Frozen(), 7U);
  r.Freeze(1000);
  EXPECT_EQ(r.Frozen(), r.Contiguous());
}

TEST(L7ReassemblyTest, BeforeTheBase) {
  Reassembler r(1000);
  auto before = r.Place(990, B("0123456789"), Hdr(), 0);
  EXPECT_EQ(before.status, PlaceStatus::kBeforeBase);
  // Straddling the base: the part before it is trimmed.
  auto straddle = r.Place(995, B("01234abc"), Hdr(), 0);
  EXPECT_EQ(straddle.status, PlaceStatus::kPlaced);
  EXPECT_EQ(straddle.trimmed, 5U);
  EXPECT_EQ(Str(r.Prefix()), "abc");
  EXPECT_EQ(r.Segments()[0].start, -5);
}

TEST(L7ReassemblyTest, TheSequenceWraps) {
  uint32_t base = 0xfffffffa;
  Reassembler r(base);
  r.Place(base, B("abc"), Hdr(), 0);
  // 0xfffffffd, 0xfffffffe, 0xffffffff, then 0, 1, 2.
  r.Place(0xfffffffd, B("def"), Hdr(), 0);
  r.Place(0, B("ghi"), Hdr(), 0);
  EXPECT_EQ(Str(r.Prefix()), "abcdefghi");
  // A copy 2^31 away is before the base, not far past it.
  EXPECT_EQ(r.Place(base + 0x80000000U, B("x"), Hdr(), 0).status,
            PlaceStatus::kBeforeBase);
  EXPECT_EQ(r.Place(base - 1, B("x"), Hdr(), 0).status,
            PlaceStatus::kBeforeBase);
}

TEST(L7ReassemblyTest, TheBound) {
  Reassembler r(0);
  Bytes chunk(kCopyMax - 40, 'a');
  size_t off = 0;
  while (off < kReassemblyMax) {
    auto p = r.Place(static_cast<uint32_t>(off), chunk, Hdr(), 0);
    ASSERT_EQ(p.status, PlaceStatus::kPlaced);
    off += chunk.size();
  }
  EXPECT_EQ(r.Contiguous(), kReassemblyMax);
  EXPECT_EQ(r.Top(), kReassemblyMax);
  EXPECT_EQ(
      r.Place(static_cast<uint32_t>(kReassemblyMax), B("x"), Hdr(), 0).status,
      PlaceStatus::kBeyond);
  // The buffer is the bound, and its bitmap, not a doubling past it.
  EXPECT_LE(r.Footprint(), kReassemblyMax + ((kReassemblyMax + 7) / 8) +
                               (4 * sizeof(SegmentShape)));
}

TEST(L7ReassemblyTest, GrowsInSteps) {
  Reassembler r(0);
  EXPECT_EQ(r.Footprint(), 0U);
  r.Place(0, Bytes(100, 1), Hdr(), 0);
  size_t one = r.Footprint();
  EXPECT_LT(one, kReassemblyStep + (kReassemblyStep / 8) +
                     (2 * sizeof(SegmentShape)));
  // A copy far ahead grows the buffer to it, no further.
  r.Place(10000, Bytes(100, 1), Hdr(), 0);
  EXPECT_LT(r.Footprint(), 12288 + (12288 / 8) + (4 * sizeof(SegmentShape)));
}

TEST(L7ReassemblyTest, ShapesKeepHeadersAndGso) {
  Reassembler r(0);
  testing::PacketSpec spec;
  spec.tcp_options = Bytes(12, 1);
  Bytes hdr = testing::Headers(spec, 0);
  r.Place(0, Bytes(2896, 'x'), hdr, 1448);
  ASSERT_EQ(r.Segments().size(), 1U);
  const SegmentShape& s = r.Segments()[0];
  EXPECT_EQ(s.start, 0);
  EXPECT_EQ(s.length, 2896U);
  EXPECT_EQ(s.gso_size, 1448);
  EXPECT_EQ(Bytes(s.Header().begin(), s.Header().end()), hdr);
  EXPECT_EQ(s.order, 0);
  // Headers past the bound are refused whole.
  EXPECT_EQ(r.Place(5000, B("y"), Bytes(kHeaderMax + 1, 0), 0).status,
            PlaceStatus::kHeaderTooLong);
  EXPECT_FALSE(r.Has(5000));
}

TEST(L7ReassemblyTest, ShapesAreBounded) {
  Reassembler r(0);
  for (size_t i = 0; i < kSegmentsMax; ++i) {
    ASSERT_EQ(r.Place(static_cast<uint32_t>(i), B("a"), Hdr(), 0).status,
              PlaceStatus::kPlaced);
  }
  // A duplicate still lands (it needs no shape); a new byte does not.
  EXPECT_EQ(r.Place(0, B("b"), Hdr(), 0).status, PlaceStatus::kPlaced);
  EXPECT_EQ(r.Place(kSegmentsMax, B("c"), Hdr(), 0).status,
            PlaceStatus::kSegmentsFull);
  EXPECT_FALSE(r.Has(kSegmentsMax));
  EXPECT_EQ(r.Contiguous(), kSegmentsMax);
}

TEST(L7ReassemblyTest, EmptyCopies) {
  Reassembler r(0);
  EXPECT_EQ(r.Place(0, {}, Hdr(), 0).status, PlaceStatus::kEmpty);
  EXPECT_EQ(r.Segments().size(), 0U);
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
