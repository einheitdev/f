/// @file tls.cc
/// @brief The TLS ClientHello parser.
///
/// Its answers are `fwl/fwl/l7_parse.py`'s, reason for reason: that
/// parser is the oracles' own, and the two must not disagree on what a
/// flow's first bytes say (tests/fuzz/differential.py).

#include "f/l7/tls.h"

#include <algorithm>
#include <bitset>
#include <expected>
#include <optional>
#include <utility>

#include "f/l7/bounds.h"
#include "f/l7/bytes.h"
#include "f/l7/name.h"
#include "f/l7/reader.h"

namespace f::l7 {

namespace {

constexpr uint8_t kContentHandshake = 22;
constexpr uint8_t kRecordMajor = 3;
constexpr uint8_t kRecordMinorMax = 4;
constexpr uint8_t kHandshakeClientHello = 1;
constexpr size_t kHandshakeHeader = 4;
constexpr size_t kRandom = 32;
constexpr size_t kSessionIdMax = 32;
constexpr uint8_t kNameTypeHost = 0;
// Offsets in a record header.
constexpr size_t kRecordVersion = 1;
constexpr size_t kRecordMinor = 2;
constexpr size_t kRecordLength = 3;

auto Malformed(TlsError error) -> TlsResult {
  TlsResult r;
  r.status = TlsStatus::kMalformed;
  r.error = error;
  return r;
}

auto NotTls() -> TlsResult {
  TlsResult r;
  r.status = TlsStatus::kNotTls;
  return r;
}

auto NeedMore() -> TlsResult {
  return TlsResult{};
}

/// Reads with a reason for each failure, as the reference reads: a
/// failed read is that field's error.
class BodyReader {
 public:
  explicit BodyReader(std::span<const uint8_t> data) : r_(data) {}

  [[nodiscard]] auto Remaining() const -> size_t { return r_.Remaining(); }

  auto Uint(int width, TlsError why) -> std::expected<uint32_t, TlsError> {
    std::optional<uint32_t> v;
    if (width == 1) {
      v = r_.U8();
    } else if (width == 2) {
      v = r_.U16();
    } else {
      v = r_.U24();
    }
    if (!v) {
      return std::unexpected(why);
    }
    return *v;
  }

  auto Take(size_t n, TlsError why)
      -> std::expected<std::span<const uint8_t>, TlsError> {
    auto b = r_.Bytes(n);
    if (!b) {
      return std::unexpected(why);
    }
    return *b;
  }

  /// A vector's body, its length `width` bytes, both read for `why`.
  auto Vector(int width, TlsError why)
      -> std::expected<std::span<const uint8_t>, TlsError> {
    auto n = Uint(width, why);
    if (!n) {
      return std::unexpected(why);
    }
    return Take(*n, why);
  }

 private:
  Reader r_;
};

/// RFC 6066 § 3: a non-empty list of non-empty names filling the
/// extension; the first `host_name` kept, other name types skipped.
auto ReadServerName(std::span<const uint8_t> data, ClientHello* hello)
    -> TlsError {
  constexpr TlsError kBad = TlsError::kBadServerName;
  BodyReader ext(data);
  auto list = ext.Vector(2, kBad);
  if (!list || ext.Remaining() != 0 || list->empty()) {
    return kBad;
  }
  BodyReader r(*list);
  std::optional<std::span<const uint8_t>> host;
  while (r.Remaining() != 0) {
    auto type = r.Uint(1, kBad);
    if (!type) {
      return kBad;
    }
    auto name = r.Vector(2, kBad);
    if (!name || name->empty()) {
      return kBad;
    }
    if (*type == kNameTypeHost && !host) {
      host = *name;
    }
  }
  if (!host) {
    return TlsError::kNone;
  }
  auto norm = NormaliseHostName(*host);
  hello->sni_status = norm ? FieldStatus::kValid : FieldStatus::kMalformed;
  if (norm) {
    hello->sni = std::move(*norm);
  }
  return TlsError::kNone;
}

/// RFC 7301 § 3.1: a non-empty list of non-empty names filling the
/// extension, the first `kAlpnEntriesMax` kept.
auto ReadAlpn(std::span<const uint8_t> data, ClientHello* hello) -> TlsError {
  constexpr TlsError kBad = TlsError::kBadAlpn;
  BodyReader ext(data);
  auto list = ext.Vector(2, kBad);
  if (!list || ext.Remaining() != 0 || list->empty()) {
    return kBad;
  }
  BodyReader r(*list);
  std::vector<std::string> names;
  while (r.Remaining() != 0) {
    auto name = r.Vector(1, kBad);
    if (!name || name->empty()) {
      return kBad;
    }
    if (name->size() == sizeof(uint16_t) && IsGrease(Load16(*name, 0))) {
      hello->grease = true;
    }
    if (names.size() < kAlpnEntriesMax) {
      names.emplace_back(name->begin(), name->end());
    }
  }
  hello->alpn = std::move(names);
  hello->alpn_status = FieldStatus::kValid;
  return TlsError::kNone;
}

/// RFC 8446 § 4.2.1, the ClientHello form: a list of 2-byte versions
/// filling the extension.
auto ReadVersions(std::span<const uint8_t> data, ClientHello* hello)
    -> TlsError {
  constexpr TlsError kBad = TlsError::kBadSupportedVersions;
  BodyReader r(data);
  auto n = r.Uint(1, kBad);
  if (!n || *n != r.Remaining() || *n < 2 || *n % 2 != 0) {
    return kBad;
  }
  std::vector<uint16_t> versions;
  versions.reserve(*n / 2);
  while (r.Remaining() != 0) {
    auto v = static_cast<uint16_t>(r.Uint(2, kBad).value_or(0));
    if (IsGrease(v)) {
      hello->grease = true;
    }
    versions.push_back(v);
  }
  hello->versions = std::move(versions);
  hello->versions_status = FieldStatus::kValid;
  return TlsError::kNone;
}

/// The extensions, `r`'s remaining bytes after their length: each type
/// at most once (RFC 8446 § 4.2).
auto ReadExtensions(BodyReader& r, ClientHello* hello) -> TlsError {
  std::bitset<UINT16_MAX + 1> seen;
  while (r.Remaining() != 0) {
    auto type = r.Uint(2, TlsError::kBadExtension);
    if (!type) {
      return TlsError::kBadExtension;
    }
    auto data = r.Vector(2, TlsError::kBadExtension);
    if (!data) {
      return TlsError::kBadExtension;
    }
    if (seen.test(*type)) {
      return TlsError::kDuplicateExtension;
    }
    seen.set(*type);
    ++hello->extensions;
    if (IsGrease(static_cast<uint16_t>(*type))) {
      hello->grease = true;
    }
    TlsError error = TlsError::kNone;
    switch (*type) {
      case kExtServerName:
        error = ReadServerName(*data, hello);
        break;
      case kExtAlpn:
        error = ReadAlpn(*data, hello);
        break;
      case kExtSupportedVersions:
        error = ReadVersions(*data, hello);
        break;
      case kExtEch:
        hello->ech = true;
        if (!data->empty()) {
          hello->ech_type = (*data)[0];
        }
        break;
      default:
        break;
    }
    if (error != TlsError::kNone) {
      return error;
    }
  }
  return TlsError::kNone;
}

/// The ClientHello body (RFC 8446 § 4.1.2). `legacy_version` is kept,
/// not judged: RFC 8446 says to ignore it.
auto ReadBody(std::span<const uint8_t> body, ClientHello* hello) -> TlsError {
  BodyReader r(body);
  auto version = r.Uint(2, TlsError::kBadLength);
  if (!version || !r.Take(kRandom, TlsError::kBadLength)) {
    return TlsError::kBadLength;
  }
  hello->legacy_version = static_cast<uint16_t>(*version);
  auto sid = r.Uint(1, TlsError::kBadSessionId);
  if (!sid || *sid > kSessionIdMax || !r.Take(*sid, TlsError::kBadSessionId)) {
    return TlsError::kBadSessionId;
  }
  auto suites = r.Vector(2, TlsError::kBadCipherSuites);
  if (!suites || suites->size() < 2 || suites->size() % 2 != 0) {
    return TlsError::kBadCipherSuites;
  }
  hello->cipher_suites = suites->size() / 2;
  for (size_t i = 0; i < suites->size(); i += 2) {
    if (IsGrease(Load16(*suites, i))) {
      hello->grease = true;
    }
  }
  auto compression = r.Vector(1, TlsError::kBadCompression);
  if (!compression || compression->empty()) {
    return TlsError::kBadCompression;
  }
  // TLS 1.2 and earlier may end here, with no extensions at all.
  if (r.Remaining() == 0) {
    return TlsError::kNone;
  }
  auto len = r.Uint(2, TlsError::kBadExtensionsLength);
  if (!len || *len != r.Remaining()) {
    return TlsError::kBadExtensionsLength;
  }
  return ReadExtensions(r, hello);
}

/// Handshake records in `[0, end)` of a stream already walked.
auto RecordsIn(std::span<const uint8_t> stream, size_t end) -> size_t {
  size_t n = 0;
  for (size_t p = 0; p < end;
       p += kTlsRecordHeader + Load16(stream, p + kRecordLength)) {
    ++n;
  }
  return n;
}

}  // namespace

auto ParseClientHello(std::span<const uint8_t> stream) -> TlsResult {
  // The handshake message as gathered from the records: the first
  // record's payload where it lies, or, once a second record adds to
  // it, a copy into a buffer whose size is a constant.
  std::span<const uint8_t> first;
  std::vector<uint8_t> gathered;
  bool multi = false;
  std::optional<size_t> total;
  size_t pos = 0;
  while (true) {
    size_t avail = stream.size() - pos;
    if (avail < kTlsRecordHeader) {
      if (pos + kTlsRecordHeader > kReassemblyMax) {
        return Malformed(TlsError::kReassemblyTooLong);
      }
      // The bytes there are must still be a handshake record's start.
      if (avail > 0 && stream[pos] != kContentHandshake) {
        return pos == 0 ? NotTls() : Malformed(TlsError::kNotHandshake);
      }
      if (avail > kRecordVersion &&
          stream[pos + kRecordVersion] != kRecordMajor) {
        return Malformed(TlsError::kBadRecordVersion);
      }
      if (avail > kRecordMinor &&
          stream[pos + kRecordMinor] > kRecordMinorMax) {
        return Malformed(TlsError::kBadRecordVersion);
      }
      return NeedMore();
    }
    if (stream[pos] != kContentHandshake) {
      return pos == 0 ? NotTls() : Malformed(TlsError::kNotHandshake);
    }
    if (stream[pos + kRecordVersion] != kRecordMajor ||
        stream[pos + kRecordMinor] > kRecordMinorMax) {
      return Malformed(TlsError::kBadRecordVersion);
    }
    size_t len = Load16(stream, pos + kRecordLength);
    if (len > kTlsRecordMax) {
      return Malformed(TlsError::kRecordTooLong);
    }
    if (len == 0) {
      return Malformed(TlsError::kEmptyRecord);
    }
    size_t end = pos + kTlsRecordHeader + len;
    if (end > kReassemblyMax) {
      return Malformed(TlsError::kReassemblyTooLong);
    }
    auto payload =
        stream.subspan(pos + kTlsRecordHeader,
                       std::min(end, stream.size()) - pos - kTlsRecordHeader);
    if (pos == 0) {
      first = payload;
    } else {
      if (!multi) {
        gathered.reserve(kReassemblyMax);
        gathered.assign(first.begin(), first.end());
        multi = true;
      }
      gathered.insert(gathered.end(), payload.begin(), payload.end());
    }
    auto hs = multi ? std::span<const uint8_t>(gathered) : first;
    if (!hs.empty() && hs[0] != kHandshakeClientHello) {
      return Malformed(TlsError::kNotClientHello);
    }
    if (!total && hs.size() >= kHandshakeHeader) {
      size_t body = Load24(hs, 1);
      if (body > kTlsHandshakeMax) {
        return Malformed(TlsError::kHandshakeTooLong);
      }
      total = kHandshakeHeader + body;
    }
    if (end > stream.size()) {
      return NeedMore();
    }
    if (total && hs.size() >= *total) {
      // Bytes after the hello in its last record are not the hello's.
      TlsResult result;
      result.hello.record_version = Load16(stream, kRecordVersion);
      result.hello.records = RecordsIn(stream, end);
      result.hello.length = end;
      TlsError error =
          ReadBody(hs.subspan(kHandshakeHeader, *total - kHandshakeHeader),
                   &result.hello);
      if (error != TlsError::kNone) {
        return Malformed(error);
      }
      result.status = TlsStatus::kHello;
      return result;
    }
    pos = end;
  }
}

auto ParseClientHelloMessage(std::span<const uint8_t> message) -> TlsResult {
  if (message.empty()) {
    return NeedMore();
  }
  if (message[0] != kHandshakeClientHello) {
    return Malformed(TlsError::kNotClientHello);
  }
  if (message.size() < kHandshakeHeader) {
    return NeedMore();
  }
  size_t body = Load24(message, 1);
  if (body > kTlsHandshakeMax) {
    return Malformed(TlsError::kHandshakeTooLong);
  }
  if (message.size() < kHandshakeHeader + body) {
    return NeedMore();
  }
  TlsResult result;
  result.hello.length = kHandshakeHeader + body;
  TlsError error =
      ReadBody(message.subspan(kHandshakeHeader, body), &result.hello);
  if (error != TlsError::kNone) {
    return Malformed(error);
  }
  result.status = TlsStatus::kHello;
  return result;
}

auto TlsStatusName(TlsStatus status) -> std::string_view {
  switch (status) {
    case TlsStatus::kNeedMore:
      return "need-more";
    case TlsStatus::kHello:
      return "hello";
    case TlsStatus::kNotTls:
      return "not-tls";
    case TlsStatus::kMalformed:
      return "malformed";
  }
  return "?";
}

auto TlsErrorName(TlsError error) -> std::string_view {
  switch (error) {
    case TlsError::kNone:
      return "none";
    case TlsError::kNotHandshake:
      return "not_handshake";
    case TlsError::kBadRecordVersion:
      return "bad_record_version";
    case TlsError::kRecordTooLong:
      return "record_too_long";
    case TlsError::kEmptyRecord:
      return "empty_record";
    case TlsError::kReassemblyTooLong:
      return "reassembly_too_long";
    case TlsError::kNotClientHello:
      return "not_client_hello";
    case TlsError::kHandshakeTooLong:
      return "handshake_too_long";
    case TlsError::kBadLength:
      return "bad_length";
    case TlsError::kBadSessionId:
      return "bad_session_id";
    case TlsError::kBadCipherSuites:
      return "bad_cipher_suites";
    case TlsError::kBadCompression:
      return "bad_compression";
    case TlsError::kBadExtensionsLength:
      return "bad_extensions_length";
    case TlsError::kBadExtension:
      return "bad_extension";
    case TlsError::kDuplicateExtension:
      return "duplicate_extension";
    case TlsError::kBadServerName:
      return "bad_server_name";
    case TlsError::kBadAlpn:
      return "bad_alpn";
    case TlsError::kBadSupportedVersions:
      return "bad_supported_versions";
  }
  return "?";
}

}  // namespace f::l7
