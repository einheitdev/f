/// @file tls.h
/// @brief The TLS ClientHello parser (LAYER7_REDESIGN.md § 3, § 10).
///
/// One pass over the opening bytes of a flow: record headers, the
/// handshake header (gathered across consecutive handshake records up
/// to 16 KiB), version, random, session id, cipher suites, compression
/// and the extensions, of which it keeps `server_name` (the
/// `host_name`), `application_layer_protocol_negotiation`,
/// `supported_versions` and whether `encrypted_client_hello` was
/// offered. Every length is checked against its enclosing length before
/// use; nothing is allocated by a length the input states. A malformed
/// input is a status, never an exception or an abort.

#ifndef INCLUDE_F_L7_TLS_H_
#define INCLUDE_F_L7_TLS_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "f/l7/bytes.h"

namespace f::l7 {

/// What the bytes so far are.
enum class TlsStatus : uint8_t {
  /// A prefix of a ClientHello: wait for more.
  kNeedMore,
  /// A whole, well-formed ClientHello.
  kHello,
  /// Not TLS at all: the first byte is not a handshake record's.
  kNotTls,
  /// TLS-shaped, but not a well-formed ClientHello within the bounds.
  kMalformed,
};

/// Why a ClientHello is malformed. The names (`TlsErrorName`) are
/// `fwl/fwl/l7_parse.py`'s reason tokens, held to it by the
/// differential test (tests/fuzz/differential.py).
enum class TlsError : uint8_t {
  kNone,
  kNotHandshake,
  kBadRecordVersion,
  kRecordTooLong,
  kEmptyRecord,
  kReassemblyTooLong,
  kNotClientHello,
  kHandshakeTooLong,
  kBadLength,
  kBadSessionId,
  kBadCipherSuites,
  kBadCompression,
  kBadExtensionsLength,
  kBadExtension,
  kDuplicateExtension,
  kBadServerName,
  kBadAlpn,
  kBadSupportedVersions,
};

/// A field's state: not offered, offered and usable, or offered and
/// not of the form f-l7 compares.
enum class FieldStatus : uint8_t {
  kAbsent,
  kValid,
  kMalformed,
};

/// The TLS extension numbers f-l7 reads.
inline constexpr uint16_t kExtServerName = 0;
inline constexpr uint16_t kExtAlpn = 16;
inline constexpr uint16_t kExtSupportedVersions = 43;
inline constexpr uint16_t kExtEch = 0xfe0d;

/// GREASE values' fixed nibbles (RFC 8701 § 2).
inline constexpr uint16_t kGreaseMask = 0x0f0f;
inline constexpr uint16_t kGreaseBits = 0x0a0a;
/// `ClientHello::ech_type` when the extension had no bytes.
inline constexpr uint8_t kNoEchType = 0xff;

/// A GREASE value: 0x?a?a with both bytes equal.
constexpr auto IsGrease(uint16_t v) -> bool {
  return (v & kGreaseMask) == kGreaseBits &&
         (v >> kByteBits) == (v & kByteMask);
}

struct ClientHello {
  /// The first record's version, and the hello's `legacy_version`
  /// (not checked: RFC 8446 says to ignore it).
  uint16_t record_version = 0;
  uint16_t legacy_version = 0;
  /// Handshake records the hello was gathered from.
  size_t records = 0;
  /// Stream bytes up to the end of the record that completed it.
  size_t length = 0;
  size_t cipher_suites = 0;
  size_t extensions = 0;
  /// Any GREASE cipher suite, extension, ALPN or version.
  bool grease = false;

  /// Absent without a `host_name` entry; malformed when the first one
  /// is not a name (an IPv4 dotted quad or a bracketed literal is
  /// not).
  FieldStatus sni_status = FieldStatus::kAbsent;
  /// Canonical (name.h), when `sni_status` is kValid.
  std::string sni;

  FieldStatus alpn_status = FieldStatus::kAbsent;
  /// The offered protocols, as sent: the first `kAlpnEntriesMax` of
  /// them, the rest dropped (a longer list is well formed).
  std::vector<std::string> alpn;

  FieldStatus versions_status = FieldStatus::kAbsent;
  std::vector<uint16_t> versions;

  /// `encrypted_client_hello` offered (real or GREASE: § 5), and its
  /// first byte (0 outer, 1 inner), 0xff if it had none.
  bool ech = false;
  uint8_t ech_type = kNoEchType;
};

struct TlsResult {
  TlsStatus status = TlsStatus::kNeedMore;
  TlsError error = TlsError::kNone;
  /// Filled when `status` is kHello.
  ClientHello hello;
};

/// Parses the contiguous opening bytes of a flow. Call again with more
/// bytes after kNeedMore. Every proper prefix of a stream whose answer
/// is kHello answers kNeedMore, and an answer other than kNeedMore
/// never changes as bytes are appended.
auto ParseClientHello(std::span<const uint8_t> stream) -> TlsResult;

/// Parses a bare handshake message, as QUIC's CRYPTO stream carries
/// the ClientHello (RFC 9001 § 4: no TLS records). The same answers
/// with the same prefix property; `records` is 0 and `length` the
/// message's own (its 4-byte header and body).
auto ParseClientHelloMessage(std::span<const uint8_t> message) -> TlsResult;

auto TlsStatusName(TlsStatus status) -> std::string_view;
auto TlsErrorName(TlsError error) -> std::string_view;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_TLS_H_
