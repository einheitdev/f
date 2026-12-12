/// @file reassembly.h
/// @brief A pending flow's opening bytes, by sequence number
/// (LAYER7_REDESIGN.md § 2.4, § 2.8).
///
/// Copies are placed against the flow's base (the client's ISN + 1,
/// `l7_base`), modulo 2^32, into a buffer grown in fixed steps to the
/// bytes seen and never past `kReassemblyMax`, with a bitmap of the
/// bytes present. Out-of-order, duplicated and retransmitted copies
/// land where they belong. A later copy of a byte overwrites an earlier
/// one unless the byte is frozen: bytes `[0, Frozen())` were sent to
/// the server (a stall release, or the decided range) and are never
/// changed again, so the bytes parsed are the bytes the server gets.
///
/// Every copy that brings a byte not seen before also leaves its shape
/// (where it starts, its length, its GSO size, its IP and TCP headers),
/// which the segment builder re-injects the bytes in (segments.h).

#ifndef INCLUDE_F_L7_REASSEMBLY_H_
#define INCLUDE_F_L7_REASSEMBLY_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "f/l7/bounds.h"

namespace f::l7 {

/// A held segment as the copy showed it.
struct SegmentShape {
  /// Where its payload starts, from the base; negative if it started
  /// before the base (a retransmitted SYN's data). Signed modulo-2^32
  /// arithmetic, so a sequence wrap places it right.
  int64_t start = 0;
  /// Its payload's length, as it arrived.
  uint32_t length = 0;
  /// The GSO size the copy carried; 0 for a wire segment.
  uint16_t gso_size = 0;
  /// Arrival order among the flow's shapes.
  uint16_t order = 0;
  uint16_t header_len = 0;
  /// IP and TCP headers, as the copy carried them.
  std::array<uint8_t, kHeaderMax> header{};

  [[nodiscard]] auto End() const -> int64_t { return start + length; }

  [[nodiscard]] auto Header() const -> std::span<const uint8_t> {
    return {header.data(), header_len};
  }
};

enum class PlaceStatus : uint8_t {
  /// At least one byte of the copy was in the window.
  kPlaced,
  /// No payload.
  kEmpty,
  /// Wholly before the base.
  kBeforeBase,
  /// Wholly past `kReassemblyMax`.
  kBeyond,
  /// It brought new bytes and the flow has `kSegmentsMax` shapes
  /// already: nothing was written.
  kSegmentsFull,
  /// Headers longer than `kHeaderMax`: nothing was written.
  kHeaderTooLong,
};

/// What one copy did.
struct Placement {
  PlaceStatus status = PlaceStatus::kEmpty;
  /// Bytes present for the first time.
  size_t new_bytes = 0;
  /// Bytes present before whose value this copy changed.
  size_t overwritten = 0;
  /// Bytes in the frozen range, left as they were. The range is
  /// `[frozen_from, frozen_from + frozen_hits)`.
  size_t frozen_hits = 0;
  size_t frozen_from = 0;
  /// Bytes before the base, or past the bound, not placed.
  size_t trimmed = 0;
  /// The contiguous prefix grew.
  bool grew = false;

  /// Any byte of the buffer changed (new or overwritten).
  [[nodiscard]] auto Changed() const -> bool {
    return new_bytes > 0 || overwritten > 0;
  }
};

class Reassembler {
 public:
  explicit Reassembler(uint32_t base) : base_(base) {}

  /// Places a copy's payload, whose first byte has sequence number
  /// `seq`. `header` is the copy's IP and TCP headers and `gso_size`
  /// its GSO size, kept as the shape of the bytes it brings.
  auto Place(uint32_t seq, std::span<const uint8_t> payload,
             std::span<const uint8_t> header, uint16_t gso_size) -> Placement;

  /// Freezes `[0, upto)`, at most the contiguous prefix; freezing
  /// never shrinks.
  void Freeze(size_t upto);

  [[nodiscard]] auto Base() const -> uint32_t { return base_; }

  /// Bytes present from the base on without a gap.
  [[nodiscard]] auto Contiguous() const -> size_t { return contiguous_; }

  /// One past the highest byte present.
  [[nodiscard]] auto Top() const -> size_t { return top_; }

  [[nodiscard]] auto Frozen() const -> size_t { return frozen_; }

  /// The contiguous prefix.
  [[nodiscard]] auto Prefix() const -> std::span<const uint8_t> {
    return {data_.data(), contiguous_};
  }

  /// The buffer up to `Top()`; bytes not `Has()` are zero.
  [[nodiscard]] auto Bytes() const -> std::span<const uint8_t> {
    return {data_.data(), top_};
  }

  [[nodiscard]] auto Has(size_t offset) const -> bool;

  [[nodiscard]] auto Segments() const -> std::span<const SegmentShape> {
    return shapes_;
  }

  /// Bytes this flow holds in memory, for the caps' accounting.
  [[nodiscard]] auto Footprint() const -> size_t;

 private:
  void Grow(size_t size);

  uint32_t base_;
  size_t contiguous_ = 0;
  size_t top_ = 0;
  size_t frozen_ = 0;
  std::vector<uint8_t> data_;
  std::vector<uint8_t> bits_;
  std::vector<SegmentShape> shapes_;
};

}  // namespace f::l7

#endif  // INCLUDE_F_L7_REASSEMBLY_H_
