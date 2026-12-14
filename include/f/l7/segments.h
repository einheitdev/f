/// @file segments.h
/// @brief Packets f-l7 sends: re-injected segments, guard resends and
/// RSTs (LAYER7_REDESIGN.md § 2.5, § 2.7, § 2.9).
///
/// Pure functions from held bytes and headers to packets, IPv4 and
/// IPv6, for an `IPPROTO_RAW` socket: each packet from its IP header
/// on, every checksum computed here. Nothing is sent; a `PacketSink`
/// receives each packet.
///
/// Re-injection sends each byte from the first held segment covering
/// it (the earliest copy that brought bytes there), cut at that
/// segment's GSO size as GSO would cut it, with that segment's IP and
/// TCP headers: consecutive IP IDs, the TTL or hop limit one less, the
/// flow label and traffic class kept, SYN never set, FIN and PSH only
/// on the piece that ends the segment, CWR only on its first.

#ifndef INCLUDE_F_L7_SEGMENTS_H_
#define INCLUDE_F_L7_SEGMENTS_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include "f/l7/reassembly.h"
#include "f/l7_abi.h"

namespace f::l7 {

/// Where packets go: the raw socket, or a test's list.
class PacketSink {
 public:
  PacketSink() = default;
  PacketSink(const PacketSink&) = default;
  PacketSink(PacketSink&&) = default;
  auto operator=(const PacketSink&) -> PacketSink& = default;
  auto operator=(PacketSink&&) -> PacketSink& = default;
  virtual ~PacketSink() = default;
  virtual void Send(std::span<const uint8_t> packet) = 0;
};

enum class BuildError : uint8_t {
  kNone,
  /// A held header that is not IPv4 or IPv6 (no extension headers)
  /// with TCP, or whose lengths disagree.
  kHeader,
  /// The TTL or hop limit would reach 0: forwarding drops it too.
  kTtlExpired,
  /// A tuple whose family is neither 4 nor 6.
  kFamily,
};

struct BuildResult {
  size_t packets = 0;
  size_t bytes = 0;
  /// Bytes of the range no held segment covers, not sent.
  size_t gaps = 0;
  BuildError error = BuildError::kNone;
};

/// The shape of a packet's IP and TCP headers.
struct HeaderInfo {
  uint8_t family = 0;
  /// The IP header's length (IPv4 options included).
  size_t l3_len = 0;
  /// IP and TCP headers together.
  size_t len = 0;
};

/// Reads `header` as IPv4 (with options) or IPv6 (no extension
/// headers), then TCP (with options), all of it in the span.
auto ReadHeader(std::span<const uint8_t> header) -> std::optional<HeaderInfo>;

/// The sequence and acknowledgment numbers of a held header.
auto SeqOf(std::span<const uint8_t> header) -> std::optional<uint32_t>;
auto AckOf(std::span<const uint8_t> header) -> std::optional<uint32_t>;

/// A range of a flow's bytes, from the base: `[from, to)`.
struct ByteRange {
  size_t from = 0;
  size_t to = 0;
};

/// Re-injects `range` of a flow's bytes in the shapes they came in.
auto BuildSegments(const Reassembler& flow, ByteRange range, PacketSink& sink)
    -> BuildResult;

/// One copy as the datapath sent it: its IP and TCP headers, the
/// sequence number of its first payload byte, its payload, its GSO
/// size.
struct HeldCopy {
  std::span<const uint8_t> header;
  uint32_t seq = 0;
  std::span<const uint8_t> payload;
  uint16_t gso_size = 0;
};

/// The guard's resend (§ 2.7), and a released prefix resent while
/// pending (§ 2.8): a copy reaching into `[0, decided.size())` is sent
/// on with those bytes in place of its own, in its own headers and
/// GSO size; its bytes past the range are its own.
auto BuildResend(uint32_t base, std::span<const uint8_t> decided,
                 const HeldCopy& copy, PacketSink& sink) -> BuildResult;

/// A bare RST from `from.saddr:sport` to `from.daddr:dport` with
/// sequence number `seq`: exactly what the receiver expects, so it is
/// accepted at once (RFC 5961 § 3.2). TTL or hop limit 64. Writes into
/// `out` and returns the length, or 0 if the family is unknown or
/// `out` is short.
auto BuildRst(const Tuple& from, uint32_t seq, std::span<uint8_t> out)
    -> size_t;

/// The other direction of a tuple.
auto Reversed(const Tuple& tuple) -> Tuple;

/// What a deny resets with (§ 2.9).
struct DenyRsts {
  /// The flow as the box routes it (the copy's addresses).
  Tuple key;
  /// The flow as the client sent it.
  Tuple wire;
  uint32_t base = 0;
  /// Bytes the server was sent already (a released prefix).
  size_t frozen = 0;
  /// The acknowledgment number of the client's latest segment.
  uint32_t client_ack = 0;
};

/// Sends the RSTs of a deny: to the server from the routing view at
/// the client's first data byte, and also past the frozen prefix if
/// one was sent (the server expects one or the other); to the client
/// from the tuple it sent to, at its own acknowledgment number.
auto BuildDenyRsts(const DenyRsts& deny, PacketSink& sink) -> BuildResult;

/// A UDP datagram as the park copies it: the IP header (IPv4 with
/// options, IPv6 with none), the UDP header, its payload.
struct DatagramInfo {
  uint8_t family = 0;
  /// The IP header's length.
  size_t l3_len = 0;
  /// Where the UDP payload starts in the packet, and its length.
  size_t payload_at = 0;
  size_t payload_len = 0;
};

/// Reads `packet` as a whole UDP datagram, its lengths agreeing: not a
/// fragment, the UDP length within the IP payload.
auto ReadDatagram(std::span<const uint8_t> packet)
    -> std::optional<DatagramInfo>;

/// `packet` (a datagram `ReadDatagram` reads) as forwarding delivers
/// it, into `out`: the TTL or hop limit one less, the IPv4 header's
/// checksum and UDP's made again (an IPv4 datagram sent with no UDP
/// checksum keeps none; a copy may carry only the pseudo-header's sum).
/// The length written, or 0: not a datagram, the TTL would reach 0, or
/// `out` is short.
auto ForwardDatagram(std::span<const uint8_t> packet, std::span<uint8_t> out)
    -> size_t;

/// Whether a UDP datagram's checksum (and an IPv4 header's) is right; a
/// zero UDP checksum on IPv4 is none, and right.
auto DatagramChecksumsOk(std::span<const uint8_t> packet) -> bool;

/// The ones' complement sum of RFC 1071 over `data`, folded and
/// complemented.
auto InternetChecksum(std::span<const uint8_t> data, uint32_t initial = 0)
    -> uint16_t;

/// True if a packet's TCP checksum (and an IPv4 header's) is right.
auto ChecksumsOk(std::span<const uint8_t> packet) -> bool;

auto BuildErrorName(BuildError error) -> std::string_view;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_SEGMENTS_H_
