/// @file reader.h
/// @brief A bounds-checked reader over attacker-controlled bytes.
///
/// Every read either returns what it asked for or fails, and a failed
/// read never moves the reader: the parsers turn a failure into a
/// value ("need more", "malformed"), never read past the span. No read
/// allocates.

#ifndef INCLUDE_F_L7_READER_H_
#define INCLUDE_F_L7_READER_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include "f/l7/bytes.h"

namespace f::l7 {

class Reader {
 public:
  explicit Reader(std::span<const uint8_t> data) : data_(data) {}

  /// Bytes not yet read.
  [[nodiscard]] auto Remaining() const -> size_t { return data_.size() - pos_; }

  [[nodiscard]] auto Empty() const -> bool { return Remaining() == 0; }

  [[nodiscard]] auto Position() const -> size_t { return pos_; }

  auto U8() -> std::optional<uint8_t> {
    if (Remaining() < 1) {
      return std::nullopt;
    }
    return data_[pos_++];
  }

  auto U16() -> std::optional<uint16_t> {
    if (Remaining() < 2) {
      return std::nullopt;
    }
    uint16_t v = Load16(data_, pos_);
    pos_ += 2;
    return v;
  }

  auto U24() -> std::optional<uint32_t> {
    if (Remaining() < 3) {
      return std::nullopt;
    }
    uint32_t v = Load24(data_, pos_);
    pos_ += 3;
    return v;
  }

  /// The next `n` bytes, or nothing if fewer remain.
  auto Bytes(size_t n) -> std::optional<std::span<const uint8_t>> {
    if (Remaining() < n) {
      return std::nullopt;
    }
    auto out = data_.subspan(pos_, n);
    pos_ += n;
    return out;
  }

  /// A vector with a length prefix of `width` bytes (1, 2 or 3), as
  /// TLS writes `<floor..ceiling>` vectors: the body, or nothing if
  /// the prefix or the body is short.
  auto Vector(int width) -> std::optional<std::span<const uint8_t>> {
    size_t start = pos_;
    std::optional<uint32_t> len;
    if (width == 1) {
      auto v = U8();
      if (v) {
        len = *v;
      }
    } else if (width == 2) {
      auto v = U16();
      if (v) {
        len = *v;
      }
    } else if (width == 3) {
      len = U24();
    }
    if (!len) {
      pos_ = start;
      return std::nullopt;
    }
    auto body = Bytes(*len);
    if (!body) {
      pos_ = start;
    }
    return body;
  }

 private:
  std::span<const uint8_t> data_;
  size_t pos_ = 0;
};

}  // namespace f::l7

#endif  // INCLUDE_F_L7_READER_H_
