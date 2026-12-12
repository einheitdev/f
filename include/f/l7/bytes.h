/// @file bytes.h
/// @brief Big-endian fields in packets and records, read and written
/// through spans. The caller has checked the bounds; a span's own
/// check is the backstop.

#ifndef INCLUDE_F_L7_BYTES_H_
#define INCLUDE_F_L7_BYTES_H_

#include <cstddef>
#include <cstdint>
#include <span>

namespace f::l7 {

inline constexpr unsigned kByteBits = 8;
inline constexpr unsigned kNibbleBits = 4;
inline constexpr uint32_t kByteMask = 0xff;

/// `N` bytes at `at`, most significant first.
template <size_t N>
auto LoadBe(std::span<const uint8_t> b, size_t at) -> uint32_t {
  uint32_t v = 0;
  for (size_t i = 0; i < N; ++i) {
    v = (v << kByteBits) | b[at + i];
  }
  return v;
}

inline auto Load16(std::span<const uint8_t> b, size_t at) -> uint16_t {
  return static_cast<uint16_t>(LoadBe<sizeof(uint16_t)>(b, at));
}

inline auto Load24(std::span<const uint8_t> b, size_t at) -> uint32_t {
  return LoadBe<3>(b, at);
}

inline auto Load32(std::span<const uint8_t> b, size_t at) -> uint32_t {
  return LoadBe<sizeof(uint32_t)>(b, at);
}

/// Writes the low `N` bytes of `v` at `at`, most significant first.
template <size_t N>
void StoreBe(std::span<uint8_t> b, size_t at, uint32_t v) {
  for (size_t i = N; i > 0; --i) {
    b[at + i - 1] = static_cast<uint8_t>(v & kByteMask);
    v >>= kByteBits;
  }
}

inline void Store16(std::span<uint8_t> b, size_t at, uint16_t v) {
  StoreBe<sizeof(uint16_t)>(b, at, v);
}

inline void Store32(std::span<uint8_t> b, size_t at, uint32_t v) {
  StoreBe<sizeof(uint32_t)>(b, at, v);
}

}  // namespace f::l7

#endif  // INCLUDE_F_L7_BYTES_H_
