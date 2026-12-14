/// @file fuzz_l7_quic.cc
/// @brief libFuzzer target: the QUIC Initial reader.
///
/// The input's first byte is its mode. Mode 0: the rest is a flow's
/// datagrams, each behind a 2-byte length, given to an `InitialReader`
/// as the park would copy them (captures of real clients are seeds).
/// Mode 1: the rest is plaintext Initial payloads, framed the same way,
/// which the target seals as a client would (tests/support/quic_seal.h)
/// before the reader opens them, so the fuzzer reaches the frames, the
/// CRYPTO stream and the ClientHello under the packet protection. Mode
/// 2: the rest is a program of CRYPTO placements run against the
/// stream and a plain model of it.
///
/// Invariants: an answer once given never changes; a hello's fields are
/// within their bounds; every datagram sealed for the flow's connection
/// reads as its own (never foreign or other); the stream agrees with
/// its model byte for byte, conflicts included.

#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <vector>

#include "f/l7/bounds.h"
#include "f/l7/name.h"
#include "f/l7/quic.h"
#include "fuzz_check.h"
#include "support/quic_seal.h"

// Offsets, widths and bounds of the input program are literals; the
// input is a raw pointer, as libFuzzer passes it.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers,cppcoreguidelines-pro-bounds-pointer-arithmetic,cppcoreguidelines-pro-bounds-constant-array-index,bugprone-unchecked-optional-access)

namespace f::l7 {
namespace {

using quic::DatagramKind;
using quic::HelloStatus;
using quic::InitialReader;

void CheckReader(const InitialReader& r) {
  f::l7::fuzz::Check(r.Stream().Contiguous() <= kQuicCryptoMax);
  f::l7::fuzz::Check(r.Stream().Prefix().size() == r.Stream().Contiguous());
  f::l7::fuzz::Check(r.Dcid().size() <= quic::kCidMax);
  if (r.Status() == HelloStatus::kHello) {
    const auto& h = r.Tls().hello;
    f::l7::fuzz::Check(r.Tls().status == TlsStatus::kHello);
    f::l7::fuzz::Check(h.length <= r.Stream().Contiguous());
    f::l7::fuzz::Check(h.alpn.size() <= kAlpnEntriesMax);
    if (h.sni_status == FieldStatus::kValid) {
      f::l7::fuzz::Check(IsCanonicalName(h.sni) && h.sni.size() <= kNameMax);
    }
  }
}

/// Feeds `datagrams` to a reader; an answer once given stays.
void Run(const std::vector<std::vector<uint8_t>>& datagrams, bool sealed) {
  InitialReader r;
  std::optional<HelloStatus> final;
  for (const auto& d : datagrams) {
    auto kind = r.Add(d);
    if (sealed) {
      f::l7::fuzz::Check(kind != DatagramKind::kForeign &&
                         kind != DatagramKind::kOther);
    }
    CheckReader(r);
    if (final) {
      f::l7::fuzz::Check(r.Status() == *final);
    } else if (r.Done()) {
      final = r.Status();
    }
    // What was added and agreed reads the same when checked again.
    if (kind == DatagramKind::kInitial) {
      f::l7::fuzz::Check(r.Check(d) == DatagramKind::kInitial);
    }
  }
  r.Finish();
  f::l7::fuzz::Check(r.Done());
  if (final) {
    f::l7::fuzz::Check(r.Status() == *final);
  }
}

/// CRYPTO placements: offset (2 bytes), length (1), bytes; against a
/// map of what each place holds.
void RunStream(std::span<const uint8_t> in) {
  quic::CryptoStream s;
  std::map<size_t, uint8_t> model;
  size_t at = 0;
  while (at + 3 <= in.size()) {
    size_t off = (size_t{in[at]} << 8 | in[at + 1]) * 4;
    size_t n = std::min<size_t>(in[at + 2], in.size() - at - 3);
    auto data = in.subspan(at + 3, n);
    at += 3 + n;
    bool conflict = false;
    for (size_t i = 0; i < n; ++i) {
      auto it = model.find(off + i);
      if (off + i < kQuicCryptoMax && it != model.end() &&
          it->second != data[i]) {
        conflict = true;
      }
    }
    auto placed = s.Place(off, data);
    f::l7::fuzz::Check(placed.conflict == conflict);
    f::l7::fuzz::Check(placed.too_long ==
                       (!conflict && off + n > kQuicCryptoMax));
    if (!conflict) {
      for (size_t i = 0; i < n && off + i < kQuicCryptoMax; ++i) {
        model.emplace(off + i, data[i]);
      }
    }
    size_t contiguous = 0;
    while (model.contains(contiguous)) {
      ++contiguous;
    }
    f::l7::fuzz::Check(s.Contiguous() == contiguous);
    auto prefix = s.Prefix();
    for (size_t i = 0; i < prefix.size(); ++i) {
      f::l7::fuzz::Check(prefix[i] == model.at(i));
    }
  }
}

}  // namespace
}  // namespace f::l7

extern "C" auto LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
    -> int {
  if (size == 0) {
    return 0;
  }
  std::span<const uint8_t> in(data + 1, size - 1);
  switch (data[0] % 3) {
    case 0:
      f::l7::Run(f::l7::testing::Unframe(in), false);
      break;
    case 1: {
      // The version from the input's second byte's low bit.
      f::l7::testing::InitialSpec spec;
      if (!in.empty() && (in[0] & 1) != 0) {
        spec.version = f::l7::quic::kVersion2;
      }
      std::vector<std::vector<uint8_t>> sealed;
      uint32_t pn = 0;
      for (const auto& p : f::l7::testing::Unframe(in)) {
        // A payload a datagram the park copies could carry.
        if (p.size() > 8000) {
          continue;
        }
        spec.pn = pn++;
        sealed.push_back(f::l7::testing::SealInitial(spec, p));
      }
      f::l7::Run(sealed, true);
      break;
    }
    default:
      f::l7::RunStream(in);
      break;
  }
  return 0;
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers,cppcoreguidelines-pro-bounds-pointer-arithmetic,cppcoreguidelines-pro-bounds-constant-array-index,bugprone-unchecked-optional-access)
