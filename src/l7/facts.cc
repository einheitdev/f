/// @file facts.cc
/// @brief A flow's L7 fields from its opening bytes.

#include "f/l7/facts.h"

#include <utility>

namespace f::l7 {

namespace {

constexpr uint8_t kContentHandshake = 22;
constexpr std::string_view kShort = "short";
constexpr std::string_view kNeither = "not_tls_or_http";

auto Extract(std::span<const uint8_t> prefix, bool final) -> FactsResult {
  FactsResult r;
  r.reason = kShort;
  if (prefix.empty()) {
    if (final) {
      r.status = Extraction::kDone;
    }
    return r;
  }
  if (prefix[0] == kContentHandshake) {
    TlsResult tls = ParseClientHello(prefix);
    r.tls = tls.status;
    r.tls_error = tls.error;
    if (tls.status == TlsStatus::kHello) {
      ClientHello& h = tls.hello;
      r.status = Extraction::kDone;
      r.reason = {};
      r.parsed = h.length;
      r.facts.tls_present = true;
      r.facts.sni_status = h.sni_status;
      r.facts.sni = std::move(h.sni);
      r.facts.alpn_status = h.alpn_status;
      r.facts.alpn = std::move(h.alpn);
      r.facts.ech = h.ech ? Ech::kPresent : Ech::kNone;
    } else if (tls.status == TlsStatus::kMalformed) {
      r.status = Extraction::kDone;
      r.reason = TlsErrorName(tls.error);
    } else if (final) {
      r.status = Extraction::kDone;
    }
    return r;
  }
  r.tls = TlsStatus::kNotTls;
  RequestStart start = StartsLikeRequest(prefix);
  if (start == RequestStart::kNo) {
    r.status = Extraction::kDone;
    r.reason = kNeither;
    return r;
  }
  if (start == RequestStart::kMaybe) {
    if (final) {
      r.status = Extraction::kDone;
    }
    return r;
  }
  HttpResult http = ParseRequestHead(prefix);
  r.http = http.status;
  r.http_error = http.error;
  if (http.status == HttpStatus::kRequest) {
    r.status = Extraction::kDone;
    r.reason = {};
    r.parsed = http.head.length;
    r.facts.http_present = true;
    r.facts.host_status = http.head.host_status;
    r.facts.host = std::move(http.head.host);
  } else if (http.status == HttpStatus::kNotHttp) {
    r.status = Extraction::kDone;
    r.reason = HttpErrorName(http.error);
  } else if (final) {
    r.status = Extraction::kDone;
  }
  return r;
}

}  // namespace

auto ExtractFacts(std::span<const uint8_t> prefix) -> FactsResult {
  return Extract(prefix, false);
}

auto FinalFacts(std::span<const uint8_t> prefix) -> FactsResult {
  return Extract(prefix, true);
}

}  // namespace f::l7
