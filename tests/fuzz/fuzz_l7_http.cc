/// @file fuzz_l7_http.cc
/// @brief libFuzzer target: the request-head parser, and the facts
/// extraction that runs it after the TLS parser.

#include <cstddef>
#include <cstdint>
#include <span>

#include "f/l7/bounds.h"
#include "f/l7/facts.h"
#include "f/l7/http.h"
#include "f/l7/name.h"
#include "fuzz_check.h"

// Offsets, widths and bounds of the input program are literals; the
// input is a raw pointer, as libFuzzer passes it.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers,cppcoreguidelines-pro-bounds-pointer-arithmetic,cppcoreguidelines-pro-bounds-constant-array-index,bugprone-unchecked-optional-access)

extern "C" auto LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
    -> int {
  using f::l7::FieldStatus;
  using f::l7::HttpStatus;
  using f::l7::ParseRequestHead;
  std::span<const uint8_t> in(data, size);
  auto r = ParseRequestHead(in);
  if (r.status == HttpStatus::kRequest) {
    const auto& h = r.head;
    f::l7::fuzz::Check(h.length <= size && h.length <= f::l7::kHttpHeadMax);
    f::l7::fuzz::Check(h.length >= 4 && in[h.length - 1] == '\n');
    f::l7::fuzz::Check(!h.method.empty() && h.version_minor <= 1);
    if (h.host_status == FieldStatus::kValid) {
      f::l7::fuzz::Check(f::l7::IsCanonicalName(h.host));
    } else {
      f::l7::fuzz::Check(h.host.empty());
    }
    auto exact = ParseRequestHead(in.first(h.length));
    f::l7::fuzz::Check(exact.status == HttpStatus::kRequest &&
                       exact.head.host == h.host &&
                       exact.head.host_status == h.host_status &&
                       exact.head.length == h.length);
    f::l7::fuzz::Check(ParseRequestHead(in.first(h.length - 1)).status ==
                       HttpStatus::kNeedMore);
  }
  for (size_t n : {size / 2, size > 0 ? size - 1 : 0}) {
    auto p = ParseRequestHead(in.first(n));
    if (p.status != HttpStatus::kNeedMore) {
      f::l7::fuzz::Check(p.status == r.status && p.error == r.error);
    }
  }
  // The facts: TLS first, then HTTP; at most one of them present.
  auto facts = f::l7::ExtractFacts(in);
  f::l7::fuzz::Check(!(facts.facts.tls_present && facts.facts.http_present));
  f::l7::fuzz::Check(facts.parsed <= size);
  if (facts.facts.http_present) {
    f::l7::fuzz::Check(facts.facts.host == r.head.host);
  }
  auto final = f::l7::FinalFacts(in);
  f::l7::fuzz::Check(final.status == f::l7::Extraction::kDone);
  return 0;
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers,cppcoreguidelines-pro-bounds-pointer-arithmetic,cppcoreguidelines-pro-bounds-constant-array-index,bugprone-unchecked-optional-access)
