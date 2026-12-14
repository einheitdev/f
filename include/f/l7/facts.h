/// @file facts.h
/// @brief A flow's L7 fields, from its opening bytes (LAYER7_REDESIGN.md
/// § 2.4, § 6).
///
/// The parse runs on the contiguous prefix: a TLS record header says
/// the hello needs more, an HTTP request head ends at its blank line,
/// and anything else is "absent" at once and decided without L7
/// fields.

#ifndef INCLUDE_F_L7_FACTS_H_
#define INCLUDE_F_L7_FACTS_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "f/l7/http.h"
#include "f/l7/tls.h"

namespace f::l7 {

/// `tls.ech`'s two values (§ 5).
enum class Ech : uint8_t {
  kNone,
  kPresent,
};

/// `quic.version`: the version of a QUIC flow's first long header, 1
/// or 2 (which f-l7 reads) or another (which it cannot); absent for a
/// flow whose first datagram was none (TCP, a short header, not QUIC).
enum class QuicVersion : uint8_t {
  kAbsent,
  kV1,
  kV2,
  kOther,
};

/// What rules read. A field that is absent (or malformed) compares
/// false whatever the comparison, `!=` included.
struct Facts {
  /// `tls.present`: a well-formed ClientHello opened the flow.
  bool tls_present = false;
  FieldStatus sni_status = FieldStatus::kAbsent;
  /// `tls.sni`, canonical, when `sni_status` is kValid.
  std::string sni;
  FieldStatus alpn_status = FieldStatus::kAbsent;
  /// `tls.alpn`, when `alpn_status` is kValid.
  std::vector<std::string> alpn;
  /// `tls.ech`: meaningful only when `tls_present`.
  Ech ech = Ech::kNone;
  /// `http.present`: the flow opened with an HTTP/1.x request head.
  bool http_present = false;
  FieldStatus host_status = FieldStatus::kAbsent;
  /// `http.host`, canonical, when `host_status` is kValid.
  std::string host;
  /// `quic.version`.
  QuicVersion quic_version = QuicVersion::kAbsent;
};

enum class Extraction : uint8_t {
  /// The prefix may still become a hello or a request head.
  kNeedMore,
  /// The fields are known (some, all or none of them present).
  kDone,
};

struct FactsResult {
  Extraction status = Extraction::kNeedMore;
  Facts facts;
  /// Bytes of the prefix the parse took: the hello's records or the
  /// request head; 0 when neither opened the flow.
  size_t parsed = 0;
  /// Why the fields are what they are, in `fwl/fwl/l7_parse.py`'s
  /// tokens: empty when a hello or a head was read, `short` while more
  /// is needed, else the parser's reason (`not_tls_or_http` when the
  /// bytes are neither).
  std::string_view reason;
  /// The parsers' own answers, for counters and tests.
  TlsStatus tls = TlsStatus::kNeedMore;
  TlsError tls_error = TlsError::kNone;
  HttpStatus http = HttpStatus::kNeedMore;
  HttpError http_error = HttpError::kNone;
};

/// The fields of a flow whose contiguous opening bytes are `prefix`,
/// as `l7_parse.parse` reads them: TLS if the first byte is a handshake
/// record's, HTTP if the bytes start with a method and a space, need
/// more while too short to tell, else neither.
auto ExtractFacts(std::span<const uint8_t> prefix) -> FactsResult;

/// The fields when the bytes will never be whole (the deadline):
/// whatever `prefix` says now, with need-more taken as absent.
auto FinalFacts(std::span<const uint8_t> prefix) -> FactsResult;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_FACTS_H_
