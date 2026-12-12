/// @file fuzz_l7_packets.cc
/// @brief libFuzzer target: the packet builders over arbitrary held
/// headers and tuples: whatever a copy's headers say, what goes out
/// is a well-formed packet with right checksums, or nothing.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

#include "f/l7/bounds.h"
#include "f/l7/segments.h"
#include "fuzz_check.h"

// Offsets, widths and bounds of the input program are literals; the
// input is a raw pointer, as libFuzzer passes it.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers,cppcoreguidelines-pro-bounds-pointer-arithmetic,cppcoreguidelines-pro-bounds-constant-array-index,bugprone-unchecked-optional-access)

namespace {

class Check : public f::l7::PacketSink {
 public:
  void Send(std::span<const uint8_t> packet) override {
    f::l7::fuzz::Check(packet.size() <= f::l7::kHeaderMax + f::l7::kPacketMax);
    f::l7::fuzz::Check(f::l7::ReadHeader(packet).has_value());
    f::l7::fuzz::Check(f::l7::ChecksumsOk(packet));
    ++count;
  }

  size_t count = 0;
};

}  // namespace

extern "C" auto LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
    -> int {
  if (size < 12) {
    return 0;
  }
  size_t hl = data[0] % (f::l7::kHeaderMax + 8);
  uint32_t base = 0;
  uint32_t seq = 0;
  uint16_t gso = 0;
  std::memcpy(&base, data + 1, 4);
  std::memcpy(&seq, data + 5, 4);
  std::memcpy(&gso, data + 9, 2);
  uint8_t decided_len = data[11];
  std::span<const uint8_t> rest(data + 12, size - 12);
  auto header = rest.first(std::min(hl, rest.size()));
  auto payload = rest.subspan(header.size());
  // Whatever the bytes, reading them is safe, and a checksum check of
  // them is an answer.
  (void)f::l7::ChecksumsOk(rest);
  auto info = f::l7::ReadHeader(header);
  if (info) {
    f::l7::fuzz::Check(info->len <= header.size());
  }
  Check sink;
  auto decided = payload.first(std::min<size_t>(decided_len, payload.size()));
  auto r = f::l7::BuildResend(
      base, decided,
      {.header = header, .seq = seq, .payload = payload, .gso_size = gso},
      sink);
  if (!info) {
    f::l7::fuzz::Check(r.error == f::l7::BuildError::kHeader);
  }
  f::l7::fuzz::Check(r.packets == sink.count);
  // RSTs from a tuple made of the same bytes.
  f::l7::Tuple t;
  t.family = (data[0] & 1) != 0 ? f::l7::kFamilyIpv6 : f::l7::kFamilyIpv4;
  for (size_t i = 0; i < 16 && i < rest.size(); ++i) {
    t.saddr[i] = rest[i];
  }
  t.sport = static_cast<uint16_t>(base);
  t.dport = static_cast<uint16_t>(seq);
  std::array<uint8_t, 60> buf{};
  size_t n = f::l7::BuildRst(t, seq, buf);
  f::l7::fuzz::Check(n == 40 || n == 60);
  f::l7::fuzz::Check(
      f::l7::ChecksumsOk(std::span<const uint8_t>(buf.data(), n)));
  return 0;
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers,cppcoreguidelines-pro-bounds-pointer-arithmetic,cppcoreguidelines-pro-bounds-constant-array-index,bugprone-unchecked-optional-access)
