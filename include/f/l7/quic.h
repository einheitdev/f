/// @file quic.h
/// @brief A QUIC client's Initial packets, read without any key the
/// box lacks (LAYER7_REDESIGN.md § 4).
///
/// A client protects its Initial packets with keys derived from the
/// Destination Connection ID of its first Initial and a salt every
/// QUIC version publishes (RFC 9001 § 5.2; RFC 9369 § 3.3 for QUIC v2).
/// This reads them as the server would: the long header, then header
/// protection removed (AES-128 over a 16-byte sample), the payload
/// opened (AES-128-GCM), the frames read, and the CRYPTO frames placed
/// by offset into one stream, which carries the TLS ClientHello as a
/// bare handshake message (no TLS records). Nothing is terminated and
/// nothing is sent; the keys are the ones QUIC leaves readable on
/// purpose.
///
/// Bounds (§ 10): at most `kQuicInitialsMax` datagrams of a flow and
/// `kQuicCryptoMax` bytes of CRYPTO data are read; a connection ID is
/// at most 20 bytes; nothing is allocated by a length the input states.
/// A malformed input is a value, never an exception or an abort.

#ifndef INCLUDE_F_L7_QUIC_H_
#define INCLUDE_F_L7_QUIC_H_

#include <array>
#include <bitset>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include "f/l7/bounds.h"
#include "f/l7/tls.h"

namespace f::l7::quic {

/// The versions read (RFC 9000, RFC 9369).
inline constexpr uint32_t kVersion1 = 0x00000001;
inline constexpr uint32_t kVersion2 = 0x6b3343cf;
/// A connection ID's longest form in versions 1 and 2.
inline constexpr size_t kCidMax = 20;
/// AES-128: the key, the GCM nonce, the tag, the header protection
/// sample.
inline constexpr size_t kKeyBytes = 16;
inline constexpr size_t kIvBytes = 12;
inline constexpr size_t kTagBytes = 16;
inline constexpr size_t kSampleBytes = 16;
/// The largest datagram read: the park copies at most this much.
inline constexpr size_t kDatagramMax = kCopyMax;

/// Whose Initial keys: the client's protect what f-l7 reads; the
/// server's are here for RFC 9001's test vectors and for tests.
enum class Side : uint8_t { kClient, kServer };

/// The keys of one side's Initial packets.
struct InitialKeys {
  std::array<uint8_t, kKeyBytes> key{};
  std::array<uint8_t, kIvBytes> iv{};
  std::array<uint8_t, kKeyBytes> hp{};
};

/// Fetches the library's algorithms and runs each once, in the thread
/// that calls it: what must happen before f-l7's seccomp filter, since
/// the first use may read OpenSSL's configuration. False if the
/// library has no AES-128-GCM.
auto Warm() -> bool;

/// The Initial keys of `version` (1 or 2) for a first Destination
/// Connection ID `dcid`, or nothing for another version or a CID over
/// 20 bytes. The library's error, if any, is nothing too.
auto DeriveInitialKeys(uint32_t version, std::span<const uint8_t> dcid,
                       Side side = Side::kClient)
    -> std::optional<InitialKeys>;

/// The long header's packet types, by meaning (their bits differ
/// between versions 1 and 2).
enum class PacketType : uint8_t {
  kInitial,
  kZeroRtt,
  kHandshake,
  kRetry,
  /// A short header (1-RTT) packet: runs to the end of the datagram.
  kShort,
  /// A long header of a version neither 1 nor 2 (or version
  /// negotiation): its layout past the connection IDs is unknown.
  kOtherVersion,
};

/// Why a datagram, a packet or a stream is not what it should be.
/// The names (`QuicErrorName`) are the reason tokens of
/// `fwl/fwl/l7_quic.py`.
enum class QuicError : uint8_t {
  kNone,
  /// Shorter than its header says.
  kShort,
  /// A connection ID over 20 bytes.
  kBadCid,
  /// A length (token, packet) that does not fit.
  kBadLength,
  /// Too short to take a header protection sample.
  kNoSample,
  /// The AEAD tag did not verify: not this flow's Initial keys.
  kDecrypt,
  /// A frame no Initial may carry, or one cut short.
  kBadFrame,
  /// CRYPTO data past `kQuicCryptoMax`.
  kCryptoTooLong,
  /// The library failed (no AES): never the input's fault.
  kCrypto,
};

/// One long header, read.
struct LongHeader {
  uint32_t version = 0;
  PacketType type = PacketType::kOtherVersion;
  std::span<const uint8_t> dcid;
  std::span<const uint8_t> scid;
  std::span<const uint8_t> token;
  /// From the packet's first byte: where the packet number starts, and
  /// where the packet ends (its Length field), for Initial, 0-RTT and
  /// Handshake; the datagram's end for Retry and another version.
  size_t pn_offset = 0;
  size_t end = 0;
};

/// Reads the long header of the packet at the start of `packet` (the
/// rest of the datagram from that packet on). Not a long header (the
/// top bit clear): kShort, with `end` the whole span.
auto ReadLongHeader(std::span<const uint8_t> packet)
    -> std::pair<LongHeader, QuicError>;

/// One Initial packet, opened.
struct Opened {
  uint64_t packet_number = 0;
  /// The plaintext frames, in the caller's buffer.
  std::span<const uint8_t> frames;
};

/// Removes header protection and opens the Initial packet `header`
/// describes, at the start of `packet`, with `keys`. `buffer` holds at
/// least the packet (`header.end` bytes): the header with protection
/// removed goes at its start, the frames after it.
auto OpenInitial(std::span<const uint8_t> packet, const LongHeader& header,
                 const InitialKeys& keys, std::span<uint8_t> buffer)
    -> std::pair<Opened, QuicError>;

/// A CRYPTO frame's place and bytes.
struct CryptoFrame {
  uint64_t offset = 0;
  std::span<const uint8_t> data;
};

/// Reads an Initial's frames (RFC 9000 § 12.4, Table 3: PADDING,
/// PING, ACK, CRYPTO, CONNECTION_CLOSE of the transport), calling
/// `out` with each CRYPTO frame. Anything else, or a frame cut short,
/// is kBadFrame.
auto ReadFrames(std::span<const uint8_t> frames,
                std::vector<CryptoFrame>* out) -> QuicError;

/// A variable-length integer (RFC 9000 § 16) at `*at`, which moves past
/// it; nothing if it runs past the span.
auto ReadVarint(std::span<const uint8_t> b, size_t* at)
    -> std::optional<uint64_t>;

/// The CRYPTO stream of one connection's Initials: bytes placed by
/// offset, each kept from the first frame that brought it. A later
/// frame with other bytes at a place already filled is a conflict:
/// a client showing f-l7 one hello and the server another.
class CryptoStream {
 public:
  struct Placed {
    /// New bytes joined the contiguous prefix.
    bool grew = false;
    /// Some byte differed from the one already there.
    bool conflict = false;
    /// Some byte lay past `kQuicCryptoMax`.
    bool too_long = false;
  };
  CryptoStream() = default;
  /// Places `data` at `offset`. A conflict changes nothing.
  auto Place(uint64_t offset, std::span<const uint8_t> data) -> Placed;
  /// Whether `data` at `offset` agrees with every byte already placed
  /// (bytes not placed yet agree with anything).
  [[nodiscard]] auto Agrees(uint64_t offset,
                            std::span<const uint8_t> data) const -> bool;
  /// The bytes from offset 0 with no gap.
  [[nodiscard]] auto Prefix() const -> std::span<const uint8_t>;
  [[nodiscard]] auto Contiguous() const -> size_t { return contiguous_; }

 private:
  std::vector<uint8_t> bytes_;
  std::bitset<kQuicCryptoMax> have_;
  size_t contiguous_ = 0;
};

/// What one datagram of a flow was, to the reader.
enum class DatagramKind : uint8_t {
  /// It carried an Initial of the flow's connection that opened, and
  /// its CRYPTO bytes agree with the stream.
  kInitial,
  /// It carried no Initial: a 0-RTT or short header packet, or another
  /// version's long header.
  kOther,
  /// An Initial of another connection: another version, or another
  /// DCID the connection's keys do not open. (The server's DCID, which
  /// the client takes after the server's first answer, opens with the
  /// first DCID's keys: the same connection.)
  kForeign,
  /// An Initial of the flow's connection whose CRYPTO bytes disagree
  /// with the stream: not to be sent on.
  kConflict,
  /// A long header packet of version 1 or 2 that does not read: cut
  /// short, a bad frame, or it did not open.
  kMalformed,
};

/// What the reader has made of a flow's datagrams so far.
enum class HelloStatus : uint8_t {
  /// The stream may still become a ClientHello: wait for more.
  kNeedMore,
  /// A whole, well-formed ClientHello.
  kHello,
  /// The flow's first datagram is not a readable QUIC Initial: no
  /// fields (an unknown version, a short header, not QUIC at all).
  kNotQuic,
  /// QUIC of version 1 or 2, but no well-formed ClientHello within the
  /// bounds.
  kMalformed,
};

/// One flow's client Initials, datagram by datagram.
class InitialReader {
 public:
  InitialReader() = default;

  /// Reads one UDP payload of the flow. The first datagram decides
  /// which connection the flow is: the first DCID of its first Initial.
  auto Add(std::span<const uint8_t> datagram) -> DatagramKind;
  /// Checks a datagram against what was read, placing nothing: kInitial
  /// when every Initial in it is the connection's and its CRYPTO bytes
  /// agree with the stream; kOther when it carries no Initial.
  [[nodiscard]] auto Check(std::span<const uint8_t> datagram) const
      -> DatagramKind;

  [[nodiscard]] auto Status() const -> HelloStatus { return status_; }
  [[nodiscard]] auto Error() const -> QuicError { return error_; }
  /// The TLS parser's answer once the stream was parsed.
  [[nodiscard]] auto Tls() const -> const TlsResult& { return tls_; }
  [[nodiscard]] auto Version() const -> uint32_t { return version_; }
  [[nodiscard]] auto Dcid() const -> std::span<const uint8_t> {
    return std::span<const uint8_t>(dcid_).first(dcid_len_);
  }
  [[nodiscard]] auto Datagrams() const -> size_t { return datagrams_; }
  [[nodiscard]] auto Stream() const -> const CryptoStream& {
    return stream_;
  }
  /// The decision is final: no more datagrams will change it.
  [[nodiscard]] auto Done() const -> bool {
    return status_ != HelloStatus::kNeedMore;
  }
  /// No more datagrams will come: a stream still short is malformed.
  void Finish();

 private:
  /// Each Initial of `datagram` opened with the flow's keys, its
  /// CRYPTO frames given to `frames`; the kind it is.
  auto Read(std::span<const uint8_t> datagram,
            std::vector<CryptoFrame>* frames,
            std::vector<std::vector<uint8_t>>* plains,
            QuicError* error) const -> DatagramKind;
  void Parse();

  HelloStatus status_ = HelloStatus::kNeedMore;
  QuicError error_ = QuicError::kNone;
  TlsResult tls_;
  uint32_t version_ = 0;
  std::array<uint8_t, kCidMax> dcid_{};
  size_t dcid_len_ = 0;
  std::optional<InitialKeys> keys_;
  size_t datagrams_ = 0;
  /// Some Initial of the connection opened and read.
  bool read_initial_ = false;
  CryptoStream stream_;
};

auto PacketTypeName(PacketType type) -> std::string_view;
auto QuicErrorName(QuicError error) -> std::string_view;
auto HelloStatusName(HelloStatus status) -> std::string_view;
auto DatagramKindName(DatagramKind kind) -> std::string_view;

}  // namespace f::l7::quic

#endif  // INCLUDE_F_L7_QUIC_H_
