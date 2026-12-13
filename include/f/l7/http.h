/// @file http.h
/// @brief The HTTP/1 request-head parser (LAYER7_REDESIGN.md § 3).
///
/// The request line and the first `Host`, nothing else: one pass over
/// the opening bytes of a flow, line by line, to the empty line that
/// ends the head (8 KiB at most). Its answers are `fwl/fwl/l7_parse.py`'s
/// (`parse_http_head`), reason for reason: a line ends with CR LF or a
/// bare LF (RFC 9112 § 2.2); any other CR, a NUL or a control byte but
/// HTAB is invalid; the method is 1 to 20 of `A-Z`; the version
/// `HTTP/1.0` or `HTTP/1.1`; every header line a token, a colon and a
/// value (no whitespace before the colon, no obs-fold), since a head
/// f-l7 and the server read differently is a bypass.
///
/// An absolute-form target (`GET http://a.example/ HTTP/1.1`) names the
/// host a server uses, which ignores `Host` then (RFC 9112 § 3.2.2):
/// the host is the target's authority, a `Host` naming another host
/// (ports aside, case and one trailing dot ignored) makes the head
/// `host_mismatch`, and an authority with userinfo is `bad_target`.

#ifndef INCLUDE_F_L7_HTTP_H_
#define INCLUDE_F_L7_HTTP_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include "f/l7/tls.h"

namespace f::l7 {

enum class HttpStatus : uint8_t {
  /// A prefix of a request head: wait for more.
  kNeedMore,
  /// A whole, well-formed request head.
  kRequest,
  /// Not an HTTP/1 request head within the bounds.
  kNotHttp,
};

/// Why a head is not one. The names (`HttpErrorName`) are the
/// reference's reason tokens.
enum class HttpError : uint8_t {
  kNone,
  kBadRequestLine,
  kBadVersion,
  kBadHeader,
  kHeadTooLong,
  /// An absolute-form target whose authority has userinfo.
  kBadTarget,
  /// A `Host` naming another host than the absolute-form target.
  kHostMismatch,
};

struct RequestHead {
  std::string method;
  /// 0 for HTTP/1.0, 1 for HTTP/1.1.
  uint8_t version_minor = 0;
  /// Bytes of the head, its blank line included.
  size_t length = 0;
  size_t headers = 0;
  /// The host the server routes by, its port stripped, canonical
  /// (name.h): an absolute-form target's authority, else the first
  /// `Host`; absent without either, malformed when it is not a name (an
  /// address literal included). A later `Host` is not read.
  FieldStatus host_status = FieldStatus::kAbsent;
  std::string host;
  /// The target was absolute-form, and its authority as sent.
  bool absolute = false;
  std::string authority;
};

struct HttpResult {
  HttpStatus status = HttpStatus::kNeedMore;
  HttpError error = HttpError::kNone;
  RequestHead head;
};

/// Parses the contiguous opening bytes of a flow. Every proper prefix
/// of a stream whose answer is kRequest answers kNeedMore, and an
/// answer other than kNeedMore never changes as bytes are appended.
auto ParseRequestHead(std::span<const uint8_t> stream) -> HttpResult;

/// Whether bytes start like a request line: a method of 1 to 20 of
/// `A-Z` and a space (kYes), a prefix of one (kMaybe), or neither.
enum class RequestStart : uint8_t {
  kYes,
  kMaybe,
  kNo,
};

auto StartsLikeRequest(std::span<const uint8_t> stream) -> RequestStart;

auto HttpStatusName(HttpStatus status) -> std::string_view;
auto HttpErrorName(HttpError error) -> std::string_view;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_HTTP_H_
