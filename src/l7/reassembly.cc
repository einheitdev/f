/// @file reassembly.cc
/// @brief A pending flow's opening bytes, by sequence number.

#include "f/l7/reassembly.h"

#include <algorithm>
#include <cstring>

namespace f::l7 {

namespace {

constexpr auto kMax = static_cast<int64_t>(kReassemblyMax);
// The bitmap: byte `b` is bit `b % 8` of `bits_[b / 8]`.
constexpr size_t kBitShift = 3;
constexpr size_t kBitMask = 7;

auto BitmapBytes(size_t bytes) -> size_t {
  return (bytes + kBitMask) >> kBitShift;
}

}  // namespace

auto Reassembler::Has(size_t offset) const -> bool {
  if (offset >= data_.size()) {
    return false;
  }
  return ((bits_[offset >> kBitShift] >> (offset & kBitMask)) & 1U) != 0;
}

void Reassembler::Grow(size_t size) {
  if (size <= data_.size()) {
    return;
  }
  // Whole steps, never past the bound: the size follows the bytes
  // seen, not a length the input states.
  size_t cap = (size + kReassemblyStep - 1) / kReassemblyStep * kReassemblyStep;
  cap = std::min(cap, kReassemblyMax);
  // reserve() first, so the vectors hold exactly this much and do not
  // double past the bound.
  data_.reserve(cap);
  bits_.reserve(BitmapBytes(cap));
  data_.resize(cap, 0);
  bits_.resize(BitmapBytes(cap), 0);
}

auto Reassembler::Place(uint32_t seq, std::span<const uint8_t> payload,
                        std::span<const uint8_t> header, uint16_t gso_size)
    -> Placement {
  Placement p;
  if (payload.empty()) {
    return p;
  }
  if (header.size() > kHeaderMax) {
    p.status = PlaceStatus::kHeaderTooLong;
    return p;
  }
  // Modulo 2^32: a copy at most 2^31 before the base is before it.
  int64_t start = static_cast<int32_t>(seq - base_);
  int64_t end = start + static_cast<int64_t>(payload.size());
  if (end <= 0) {
    p.status = PlaceStatus::kBeforeBase;
    p.trimmed = payload.size();
    return p;
  }
  if (start >= kMax) {
    p.status = PlaceStatus::kBeyond;
    p.trimmed = payload.size();
    return p;
  }
  p.status = PlaceStatus::kPlaced;
  auto lo = static_cast<size_t>(std::max<int64_t>(start, 0));
  auto hi = static_cast<size_t>(std::min(end, kMax));
  p.trimmed = payload.size() - (hi - lo);
  size_t write_from = std::max(lo, frozen_);
  if (lo < frozen_) {
    p.frozen_from = lo;
    p.frozen_hits = std::min(hi, frozen_) - lo;
  }
  if (write_from >= hi) {
    return p;
  }
  // Count first: a copy whose shape cannot be kept writes nothing, so
  // every byte present has a shape to be re-injected in.
  size_t fresh = 0;
  for (size_t b = write_from; b < hi; ++b) {
    if (!Has(b)) {
      ++fresh;
    }
  }
  if (fresh > 0 && shapes_.size() >= kSegmentsMax) {
    p.status = PlaceStatus::kSegmentsFull;
    return p;
  }
  Grow(hi);
  for (size_t b = write_from; b < hi; ++b) {
    uint8_t v = payload[static_cast<size_t>(static_cast<int64_t>(b) - start)];
    if (!Has(b)) {
      bits_[b >> kBitShift] =
          static_cast<uint8_t>(bits_[b >> kBitShift] | (1U << (b & kBitMask)));
      data_[b] = v;
      ++p.new_bytes;
    } else if (data_[b] != v) {
      data_[b] = v;
      ++p.overwritten;
    }
  }
  if (p.new_bytes > 0) {
    SegmentShape s;
    s.start = start;
    s.length = static_cast<uint32_t>(payload.size());
    s.gso_size = gso_size;
    s.order = static_cast<uint16_t>(shapes_.size());
    s.header_len = static_cast<uint16_t>(header.size());
    std::memcpy(s.header.data(), header.data(), header.size());
    shapes_.push_back(s);
  }
  top_ = std::max(top_, hi);
  size_t was = contiguous_;
  while (contiguous_ < top_ && Has(contiguous_)) {
    ++contiguous_;
  }
  p.grew = contiguous_ > was;
  return p;
}

void Reassembler::Freeze(size_t upto) {
  frozen_ = std::max(frozen_, std::min(upto, contiguous_));
}

auto Reassembler::Footprint() const -> size_t {
  return data_.capacity() + bits_.capacity() +
         (shapes_.capacity() * sizeof(SegmentShape));
}

}  // namespace f::l7
