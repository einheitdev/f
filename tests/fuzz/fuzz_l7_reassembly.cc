/// @file fuzz_l7_reassembly.cc
/// @brief libFuzzer target: the reassembler, under sequences of copies
/// (out of order, overlapping, duplicated, around the sequence wrap,
/// with frozen ranges), against a byte-by-byte model; and the segment
/// builder over what it holds.
///
/// The input is a program: one op byte, then its operands. The model
/// is the meaning of the reassembler written the plain way, a value or
/// nothing for every offset; after every op the two must agree, frozen
/// bytes must not have changed, and re-injecting the contiguous prefix
/// must give back exactly its bytes, in order, in packets whose
/// checksums are right.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "f/l7/bounds.h"
#include "f/l7/reassembly.h"
#include "f/l7/segments.h"
#include "fuzz_check.h"

// Offsets, widths and bounds of the input program are literals; the
// input is a raw pointer, as libFuzzer passes it.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers,cppcoreguidelines-pro-bounds-pointer-arithmetic,cppcoreguidelines-pro-bounds-constant-array-index,bugprone-unchecked-optional-access)

namespace f::l7 {
namespace {

class Input {
 public:
  explicit Input(std::span<const uint8_t> data) : data_(data) {}

  [[nodiscard]] auto Done() const -> bool { return pos_ >= data_.size(); }

  auto U8() -> uint8_t { return pos_ < data_.size() ? data_[pos_++] : 0; }

  auto U16() -> uint16_t { return static_cast<uint16_t>((U8() << 8) | U8()); }

  auto U32() -> uint32_t { return (uint32_t{U16()} << 16) | U16(); }

  /// `n` bytes of the input, or as many as are left.
  auto Take(size_t n) -> std::span<const uint8_t> {
    n = std::min(n, data_.size() - std::min(pos_, data_.size()));
    auto out = data_.subspan(std::min(pos_, data_.size()), n);
    pos_ += n;
    return out;
  }

 private:
  std::span<const uint8_t> data_;
  size_t pos_ = 0;
};

/// A valid header's family (the low bit of `pick`), TTL and IP ID.
struct HeaderSpec {
  uint8_t pick = 0;
  uint8_t ttl = 0;
  uint16_t id = 0;
};

/// A valid header of either family.
auto Header(const HeaderSpec& spec) -> std::vector<uint8_t> {
  uint8_t ttl = spec.ttl;
  uint16_t id = spec.id;
  std::vector<uint8_t> h;
  if ((spec.pick & 1) == 0) {
    h = {0x45,
         0,
         0,
         0,
         static_cast<uint8_t>(id >> 8),
         static_cast<uint8_t>(id),
         0x40,
         0,
         ttl,
         6,
         0,
         0,
         10,
         0,
         0,
         1,
         10,
         0,
         0,
         2};
  } else {
    h = {0x60, 0, 0, 0, 0, 0, 6, ttl};
    h.resize(40, 0);
    h[23] = 1;
    h[39] = 2;
  }
  std::array<uint8_t, 20> tcp = {0x9c, 0x40, 0x01, 0xbb, 0,    0, 0, 0, 0, 0, 0,
                                 0,    0x50, 0x18, 0x01, 0xf6, 0, 0, 0, 0};
  h.insert(h.end(), tcp.begin(), tcp.end());
  return h;
}

struct Model {
  std::vector<int> bytes = std::vector<int>(kReassemblyMax, -1);
  size_t frozen = 0;
  size_t shapes = 0;
};

class Check : public PacketSink {
 public:
  void Send(std::span<const uint8_t> packet) override {
    f::l7::fuzz::Check(ChecksumsOk(packet));
    auto info = ReadHeader(packet);
    f::l7::fuzz::Check(info.has_value());
    auto seq = SeqOf(packet);
    f::l7::fuzz::Check(seq.has_value());
    f::l7::fuzz::Check(*seq == next);
    auto payload = packet.subspan(info->len);
    f::l7::fuzz::Check(!payload.empty());
    got.insert(got.end(), payload.begin(), payload.end());
    next += static_cast<uint32_t>(payload.size());
  }

  uint32_t next = 0;
  std::vector<uint8_t> got;
};

void Agree(const Reassembler& r, const Model& m) {
  size_t contiguous = 0;
  while (contiguous < kReassemblyMax && m.bytes[contiguous] >= 0) {
    ++contiguous;
  }
  f::l7::fuzz::Check(r.Contiguous() == contiguous);
  f::l7::fuzz::Check(r.Frozen() == m.frozen);
  f::l7::fuzz::Check(r.Segments().size() == m.shapes);
  f::l7::fuzz::Check(r.Footprint() <= kReassemblyMax + kReassemblyMax / 8 + 1 +
                                          kSegmentsMax * sizeof(SegmentShape));
  auto bytes = r.Bytes();
  for (size_t b = 0; b < kReassemblyMax; ++b) {
    bool has = m.bytes[b] >= 0;
    f::l7::fuzz::Check(r.Has(b) == has);
    if (has) {
      f::l7::fuzz::Check(bytes[b] == static_cast<uint8_t>(m.bytes[b]));
    }
    if (b >= r.Top()) {
      f::l7::fuzz::Check(!has);
    }
  }
}

void Place(Reassembler& r, Model& m, uint32_t seq,
           std::span<const uint8_t> payload, const std::vector<uint8_t>& header,
           uint16_t gso) {
  int64_t start = static_cast<int32_t>(seq - r.Base());
  int64_t end = start + static_cast<int64_t>(payload.size());
  auto lo = static_cast<size_t>(
      std::clamp<int64_t>(start, 0, static_cast<int64_t>(kReassemblyMax)));
  auto hi = static_cast<size_t>(
      std::clamp<int64_t>(end, 0, static_cast<int64_t>(kReassemblyMax)));
  size_t fresh = 0;
  for (size_t b = std::max(lo, m.frozen); b < hi; ++b) {
    if (m.bytes[b] < 0) {
      ++fresh;
    }
  }
  auto p = r.Place(seq, payload, header, gso);
  if (payload.empty()) {
    f::l7::fuzz::Check(p.status == PlaceStatus::kEmpty);
    return;
  }
  if (end <= 0) {
    f::l7::fuzz::Check(p.status == PlaceStatus::kBeforeBase);
    return;
  }
  if (start >= static_cast<int64_t>(kReassemblyMax)) {
    f::l7::fuzz::Check(p.status == PlaceStatus::kBeyond);
    return;
  }
  if (fresh > 0 && m.shapes >= kSegmentsMax) {
    f::l7::fuzz::Check(p.status == PlaceStatus::kSegmentsFull);
    return;
  }
  f::l7::fuzz::Check(p.status == PlaceStatus::kPlaced);
  f::l7::fuzz::Check(p.new_bytes == fresh);
  for (size_t b = std::max(lo, m.frozen); b < hi; ++b) {
    m.bytes[b] = payload[static_cast<size_t>(static_cast<int64_t>(b) - start)];
  }
  if (fresh > 0) {
    ++m.shapes;
  }
}

}  // namespace
}  // namespace f::l7

extern "C" auto LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
    -> int {
  using f::l7::kReassemblyMax;
  f::l7::Input in(std::span<const uint8_t>(data, size));
  uint32_t base = in.U32();
  f::l7::Reassembler r(base);
  f::l7::Model m;
  std::vector<uint8_t> frozen_bytes;
  size_t ops = 0;
  while (!in.Done() && ops++ < 256) {
    uint8_t op = in.U8();
    switch (op % 4) {
      case 0:
      case 1: {
        // A copy: near the base mostly, anywhere sometimes.
        bool far = (op & 0x80) != 0;
        uint32_t seq = far ? in.U32()
                           : base + static_cast<uint32_t>(
                                        static_cast<int32_t>(in.U16()) - 1024);
        size_t len = in.U16() % 9000;
        uint16_t gso = (op & 0x40) != 0 ? in.U16() % 3000 : 0;
        auto header = f::l7::Header(
            {.pick = static_cast<uint8_t>(op >> 2), .ttl = 64, .id = in.U16()});
        auto bytes = in.Take(len);
        // Short inputs repeat a pattern instead of ending the program.
        std::vector<uint8_t> payload(bytes.begin(), bytes.end());
        while (payload.size() < len) {
          payload.push_back(static_cast<uint8_t>((payload.size() * 7) + op));
        }
        f::l7::Place(r, m, seq, payload, header, gso);
        break;
      }
      case 2: {
        size_t upto = in.U16() % (kReassemblyMax + 100);
        r.Freeze(upto);
        m.frozen = std::max(m.frozen, std::min(upto, r.Contiguous()));
        break;
      }
      case 3: {
        // The guard's resend of a copy against the frozen bytes.
        uint32_t seq =
            base + static_cast<uint32_t>(static_cast<int32_t>(in.U16()) - 512);
        auto payload = in.Take(in.U16() % 3000);
        f::l7::Check sink;
        sink.next =
            std::max<int64_t>(static_cast<int32_t>(seq - base), 0) + base;
        auto header = f::l7::Header(
            {.pick = static_cast<uint8_t>(op >> 2), .ttl = 9, .id = 1});
        f::l7::HeldCopy copy = {
            .header = header,
            .seq = seq,
            .payload = payload,
            .gso_size = static_cast<uint16_t>(in.U16() % 2000)};
        auto res =
            f::l7::BuildResend(base, r.Bytes().first(r.Frozen()), copy, sink);
        f::l7::fuzz::Check(res.error == f::l7::BuildError::kNone);
        int64_t start = static_cast<int32_t>(seq - base);
        for (size_t i = 0; i < sink.got.size(); ++i) {
          int64_t b = std::max<int64_t>(start, 0) + static_cast<int64_t>(i);
          uint8_t want = static_cast<size_t>(b) < r.Frozen()
                             ? r.Bytes()[static_cast<size_t>(b)]
                             : payload[static_cast<size_t>(b - start)];
          f::l7::fuzz::Check(sink.got[i] == want);
        }
        break;
      }
      default:
        break;
    }
    // Frozen bytes never change.
    auto now = r.Bytes().first(std::min(frozen_bytes.size(), r.Frozen()));
    f::l7::fuzz::Check(
        std::equal(now.begin(), now.end(), frozen_bytes.begin()));
    auto frozen = r.Bytes().first(r.Frozen());
    frozen_bytes.assign(frozen.begin(), frozen.end());
  }
  f::l7::Agree(r, m);
  // Re-injection gives back the prefix past the frozen bytes, exactly.
  f::l7::Check sink;
  sink.next = base + static_cast<uint32_t>(r.Frozen());
  auto res =
      f::l7::BuildSegments(r, {.from = r.Frozen(), .to = r.Contiguous()}, sink);
  f::l7::fuzz::Check(res.error == f::l7::BuildError::kNone);
  f::l7::fuzz::Check(res.gaps == 0);
  auto want = r.Prefix().subspan(r.Frozen());
  f::l7::fuzz::Check(sink.got.size() == want.size());
  f::l7::fuzz::Check(std::equal(want.begin(), want.end(), sink.got.begin()));
  return 0;
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers,cppcoreguidelines-pro-bounds-pointer-arithmetic,cppcoreguidelines-pro-bounds-constant-array-index,bugprone-unchecked-optional-access)
