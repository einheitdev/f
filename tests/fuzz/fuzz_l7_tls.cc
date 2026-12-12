/// @file fuzz_l7_tls.cc
/// @brief libFuzzer target: the ClientHello parser.
///
/// Beyond "no crash, no sanitizer report", it holds the parser to its
/// contract: a hello's fields are within their bounds and canonical,
/// re-parsing exactly the hello's bytes gives the same hello, a proper
/// prefix of a hello needs more, and an answer other than need-more
/// does not change when bytes are appended.

#include <cstddef>
#include <cstdint>
#include <span>

#include "f/l7/bounds.h"
#include "f/l7/name.h"
#include "f/l7/tls.h"
#include "fuzz_check.h"

// Offsets, widths and bounds of the input program are literals; the
// input is a raw pointer, as libFuzzer passes it.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers,cppcoreguidelines-pro-bounds-pointer-arithmetic,cppcoreguidelines-pro-bounds-constant-array-index,bugprone-unchecked-optional-access)

namespace f::l7 {
namespace {

void CheckHello(const ClientHello& h, size_t size) {
  f::l7::fuzz::Check(h.length <= size && h.length <= kReassemblyMax);
  f::l7::fuzz::Check(h.records >= 1);
  f::l7::fuzz::Check(h.alpn.size() <= kAlpnEntriesMax);
  f::l7::fuzz::Check(h.versions.size() <= kVersionsMax);
  if (h.sni_status == FieldStatus::kValid) {
    f::l7::fuzz::Check(IsCanonicalName(h.sni) && h.sni.size() <= kNameMax);
  } else {
    f::l7::fuzz::Check(h.sni.empty());
  }
  if (h.alpn_status != FieldStatus::kValid) {
    f::l7::fuzz::Check(h.alpn.empty());
  }
  for (const auto& p : h.alpn) {
    f::l7::fuzz::Check(!p.empty() && p.size() <= kAlpnNameMax);
  }
}

auto Same(const TlsResult& a, const TlsResult& b) -> bool {
  return a.status == b.status && a.error == b.error &&
         a.hello.sni_status == b.hello.sni_status &&
         a.hello.sni == b.hello.sni && a.hello.alpn == b.hello.alpn &&
         a.hello.versions == b.hello.versions && a.hello.ech == b.hello.ech &&
         a.hello.length == b.hello.length && a.hello.records == b.hello.records;
}

}  // namespace
}  // namespace f::l7

extern "C" auto LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
    -> int {
  using f::l7::ParseClientHello;
  using f::l7::TlsStatus;
  std::span<const uint8_t> in(data, size);
  auto r = ParseClientHello(in);
  if (r.status == TlsStatus::kHello) {
    f::l7::CheckHello(r.hello, size);
    auto exact = ParseClientHello(in.first(r.hello.length));
    f::l7::fuzz::Check(f::l7::Same(r, exact));
    f::l7::fuzz::Check(ParseClientHello(in.first(r.hello.length - 1)).status ==
                       TlsStatus::kNeedMore);
    f::l7::fuzz::Check(ParseClientHello(in.first(r.hello.length / 2)).status ==
                       TlsStatus::kNeedMore);
  } else {
    f::l7::fuzz::Check(r.hello.sni.empty() && r.hello.alpn.empty());
  }
  // An answer other than need-more for a prefix is the answer for the
  // whole input.
  for (size_t n : {size / 3, size / 2, size > 0 ? size - 1 : 0}) {
    auto p = ParseClientHello(in.first(n));
    if (p.status != TlsStatus::kNeedMore) {
      f::l7::fuzz::Check(p.status == r.status && p.error == r.error);
    }
  }
  return 0;
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers,cppcoreguidelines-pro-bounds-pointer-arithmetic,cppcoreguidelines-pro-bounds-constant-array-index,bugprone-unchecked-optional-access)
