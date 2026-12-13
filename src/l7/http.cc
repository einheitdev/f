/// @file http.cc
/// @brief The HTTP/1 request-head parser, `fwl/fwl/l7_parse.py`'s
/// `parse_http_head` reason for reason.

#include "f/l7/http.h"

#include <algorithm>
#include <array>
#include <optional>
#include <utility>

#include "f/l7/bounds.h"
#include "f/l7/name.h"

namespace f::l7 {

namespace {

constexpr size_t kMethodMax = 20;
constexpr std::array<std::string_view, 2> kVersions = {"HTTP/1.0", "HTTP/1.1"};
// Visible ASCII, and DEL (RFC 5234 appendix B.1).
constexpr uint8_t kVisibleFirst = 0x21;
constexpr uint8_t kVisibleLast = 0x7e;
constexpr uint8_t kDelete = 0x7f;
constexpr uint8_t kSpace = 0x20;

/// RFC 9110 § 5.6.2's tchar.
auto IsTchar(uint8_t c) -> bool {
  if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
      (c >= '0' && c <= '9')) {
    return true;
  }
  switch (c) {
    case '!':
    case '#':
    case '$':
    case '%':
    case '&':
    case '\'':
    case '*':
    case '+':
    case '-':
    case '.':
    case '^':
    case '_':
    case '`':
    case '|':
    case '~':
      return true;
    default:
      return false;
  }
}

/// A byte no head line may hold once its line end is gone: a control
/// byte other than HTAB (CR and LF included), or DEL.
auto IsBadLineByte(uint8_t c) -> bool {
  return (c < kSpace && c != '\t') || c == kDelete;
}

auto HasBadByte(std::span<const uint8_t> line) -> bool {
  return std::ranges::any_of(line, IsBadLineByte);
}

auto IsOws(uint8_t c) -> bool {
  return c == ' ' || c == '\t';
}

auto Lower(uint8_t c) -> uint8_t {
  return (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c - 'A' + 'a') : c;
}

auto IsHost(std::span<const uint8_t> name) -> bool {
  constexpr std::string_view kHost = "host";
  if (name.size() != kHost.size()) {
    return false;
  }
  for (size_t i = 0; i < name.size(); ++i) {
    if (Lower(name[i]) != static_cast<uint8_t>(kHost[i])) {
      return false;
    }
  }
  return true;
}

auto Trim(std::span<const uint8_t> s) -> std::span<const uint8_t> {
  size_t b = 0;
  size_t e = s.size();
  while (b < e && IsOws(s[b])) {
    ++b;
  }
  while (e > b && IsOws(s[e - 1])) {
    --e;
  }
  return s.subspan(b, e - b);
}

/// The name a Host value gives: before its first colon, the port after
/// it all digits (or none); not a bracketed literal.
auto HostOf(std::span<const uint8_t> value, std::string* name) -> FieldStatus {
  if (!value.empty() && value[0] == '[') {
    return FieldStatus::kMalformed;
  }
  auto colon = std::ranges::find(value, ':');
  auto host = value.first(static_cast<size_t>(colon - value.begin()));
  if (colon != value.end() &&
      !std::all_of(colon + 1, value.end(),
                   [](uint8_t c) { return c >= '0' && c <= '9'; })) {
    return FieldStatus::kMalformed;
  }
  auto norm = NormaliseHostName(host);
  if (!norm) {
    return FieldStatus::kMalformed;
  }
  *name = std::move(*norm);
  return FieldStatus::kValid;
}

/// An absolute-form target's authority: after a scheme (RFC 3986
/// § 3.1) and `//`, to the first `/`, `?` or `#`. Nullopt for a target
/// of any other form.
auto AuthorityOf(std::span<const uint8_t> target)
    -> std::optional<std::span<const uint8_t>> {
  auto alpha = [](uint8_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
  };
  if (target.empty() || !alpha(target[0])) {
    return std::nullopt;
  }
  size_t i = 1;
  while (i < target.size() &&
         (alpha(target[i]) || (target[i] >= '0' && target[i] <= '9') ||
          target[i] == '+' || target[i] == '.' || target[i] == '-')) {
    ++i;
  }
  if (target.size() < i + 3 || target[i] != ':' || target[i + 1] != '/' ||
      target[i + 2] != '/') {
    return std::nullopt;
  }
  auto rest = target.subspan(i + 3);
  auto end = std::ranges::find_if(
      rest, [](uint8_t c) { return c == '/' || c == '?' || c == '#'; });
  return rest.first(static_cast<size_t>(end - rest.begin()));
}

/// A `Host` value or an authority without its port, for comparing:
/// lowercase, one trailing dot gone; a bracketed literal whole.
auto HostPart(std::span<const uint8_t> value) -> std::string {
  std::span<const uint8_t> part;
  if (!value.empty() && value[0] == '[') {
    auto close = std::ranges::find(value, ']');
    part = close == value.end()
               ? value
               : value.first(static_cast<size_t>(close - value.begin()) + 1);
  } else {
    auto colon = std::ranges::find(value, ':');
    part = value.first(static_cast<size_t>(colon - value.begin()));
  }
  std::string out;
  out.reserve(part.size());
  for (uint8_t c : part) {
    out.push_back(static_cast<char>(Lower(c)));
  }
  if (!out.empty() && out.back() == '.') {
    out.pop_back();
  }
  return out;
}

auto Fail(HttpError error) -> HttpResult {
  HttpResult r;
  r.status = HttpStatus::kNotHttp;
  r.error = error;
  return r;
}

/// Splits on single spaces into exactly three parts.
auto ThreeParts(std::span<const uint8_t> line)
    -> std::optional<std::array<std::span<const uint8_t>, 3>> {
  std::array<std::span<const uint8_t>, 3> parts{};
  size_t start = 0;
  size_t n = 0;
  for (size_t i = 0; i <= line.size(); ++i) {
    if (i == line.size() || line[i] == ' ') {
      if (n == parts.size()) {
        return std::nullopt;
      }
      parts.at(n++) = line.subspan(start, i - start);
      start = i + 1;
    }
  }
  if (n != parts.size()) {
    return std::nullopt;
  }
  return parts;
}

/// The request line, its line end gone; an absolute-form target's
/// authority into `authority`, a view of `line`.
auto RequestLine(std::span<const uint8_t> line, RequestHead* head,
                 std::span<const uint8_t>* authority_out) -> HttpError {
  auto parts = ThreeParts(line);
  if (!parts || HasBadByte(line)) {
    return HttpError::kBadRequestLine;
  }
  auto [method, target, version] = *parts;
  if (method.empty() || method.size() > kMethodMax ||
      !std::ranges::all_of(method,
                           [](uint8_t c) { return c >= 'A' && c <= 'Z'; })) {
    return HttpError::kBadRequestLine;
  }
  if (target.empty() || !std::ranges::all_of(target, [](uint8_t c) {
        return c >= kVisibleFirst && c <= kVisibleLast;
      })) {
    return HttpError::kBadRequestLine;
  }
  std::string_view seen;
  for (std::string_view v : kVersions) {
    if (version.size() == v.size() &&
        std::equal(
            version.begin(), version.end(), v.begin(),
            [](uint8_t a, char b) { return a == static_cast<uint8_t>(b); })) {
      seen = v;
    }
  }
  if (seen.empty()) {
    return HttpError::kBadVersion;
  }
  if (auto authority = AuthorityOf(target)) {
    if (std::ranges::find(*authority, '@') != authority->end()) {
      return HttpError::kBadTarget;
    }
    head->absolute = true;
    head->authority.assign(authority->begin(), authority->end());
    *authority_out = *authority;
  }
  head->version_minor = static_cast<uint8_t>(seen.back() - '0');
  head->method.assign(method.begin(), method.end());
  return HttpError::kNone;
}

}  // namespace

auto StartsLikeRequest(std::span<const uint8_t> stream) -> RequestStart {
  for (size_t i = 0; i < stream.size() && i <= kMethodMax; ++i) {
    if (stream[i] == ' ') {
      return i > 0 ? RequestStart::kYes : RequestStart::kNo;
    }
    if (stream[i] < 'A' || stream[i] > 'Z') {
      return RequestStart::kNo;
    }
  }
  return stream.size() <= kMethodMax ? RequestStart::kMaybe : RequestStart::kNo;
}

auto ParseRequestHead(std::span<const uint8_t> stream) -> HttpResult {
  if (StartsLikeRequest(stream) == RequestStart::kNo) {
    return Fail(HttpError::kBadRequestLine);
  }
  HttpResult result;
  RequestHead& head = result.head;
  auto window = stream.first(std::min(stream.size(), kHttpHeadMax));
  bool request = false;
  bool host_seen = false;
  std::span<const uint8_t> host_value;
  std::span<const uint8_t> authority;
  size_t pos = 0;
  while (true) {
    auto rest = window.subspan(pos);
    auto nl = std::ranges::find(rest, '\n');
    if (nl == rest.end()) {
      if (stream.size() >= kHttpHeadMax) {
        return Fail(HttpError::kHeadTooLong);
      }
      return result;
    }
    auto line = rest.first(static_cast<size_t>(nl - rest.begin()));
    pos += line.size() + 1;
    if (!line.empty() && line.back() == '\r') {
      line = line.first(line.size() - 1);
    }
    if (!request) {
      if (auto e = RequestLine(line, &head, &authority);
          e != HttpError::kNone) {
        return Fail(e);
      }
      request = true;
      continue;
    }
    if (line.empty()) {
      break;
    }
    if (IsOws(line[0])) {
      return Fail(HttpError::kBadHeader);
    }
    auto colon = std::ranges::find(line, ':');
    auto name = line.first(static_cast<size_t>(colon - line.begin()));
    if (colon == line.end() || name.empty() ||
        !std::ranges::all_of(name, IsTchar) || HasBadByte(line)) {
      return Fail(HttpError::kBadHeader);
    }
    ++head.headers;
    if (!host_seen && IsHost(name)) {
      host_seen = true;
      host_value = Trim(line.subspan(name.size() + 1));
    }
  }
  if (head.absolute) {
    if (host_seen && HostPart(host_value) != HostPart(authority)) {
      return Fail(HttpError::kHostMismatch);
    }
    head.host_status = HostOf(authority, &head.host);
  } else if (host_seen) {
    head.host_status = HostOf(host_value, &head.host);
  }
  head.length = pos;
  result.status = HttpStatus::kRequest;
  return result;
}

auto HttpStatusName(HttpStatus status) -> std::string_view {
  switch (status) {
    case HttpStatus::kNeedMore:
      return "need-more";
    case HttpStatus::kRequest:
      return "request";
    case HttpStatus::kNotHttp:
      return "not-http";
  }
  return "?";
}

auto HttpErrorName(HttpError error) -> std::string_view {
  switch (error) {
    case HttpError::kNone:
      return "none";
    case HttpError::kBadRequestLine:
      return "bad_request_line";
    case HttpError::kBadVersion:
      return "bad_version";
    case HttpError::kBadHeader:
      return "bad_header";
    case HttpError::kHeadTooLong:
      return "head_too_long";
    case HttpError::kBadTarget:
      return "bad_target";
    case HttpError::kHostMismatch:
      return "host_mismatch";
  }
  return "?";
}

}  // namespace f::l7
