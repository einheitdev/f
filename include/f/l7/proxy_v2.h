/// @file proxy_v2.h
/// @brief The PROXY protocol version 2 header f-l7 sends an upstream
/// before a connection's bytes (LAYER7_REDESIGN.md § 12, `mode =
/// proxy_v2`).
///
/// The header (haproxy.org's proxy-protocol.txt, § 2.2): the 12-byte
/// signature, version 2 with the PROXY command, the client
/// connection's family over STREAM, the length of what follows, the
/// addresses and ports (the client's as the source, the destination
/// it connected to as the destination), then TLVs. f-l7 adds one, the
/// name the client asked for (the TLS SNI, else the HTTP Host) as
/// PP2_TYPE_AUTHORITY, when it read one. Envoy, HAProxy and Squid all
/// read it.
#ifndef INCLUDE_F_L7_PROXY_V2_H_
#define INCLUDE_F_L7_PROXY_V2_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "f/l7_abi.h"

namespace f::l7 {

/// The header's first 12 bytes.
inline constexpr std::array<uint8_t, 12> kProxyV2Signature = {
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A};
/// Version 2, command PROXY.
inline constexpr uint8_t kProxyV2Command = 0x21;
/// AF_INET or AF_INET6 over STREAM.
inline constexpr uint8_t kProxyV2Inet = 0x11;
inline constexpr uint8_t kProxyV2Inet6 = 0x21;
/// PP2_TYPE_AUTHORITY: the host name the client asked for.
inline constexpr uint8_t kPp2TypeAuthority = 0x02;
/// The fixed part: signature, command, family, length.
inline constexpr size_t kProxyV2Fixed = 16;
/// A name longer than a DNS name is not sent.
inline constexpr size_t kAuthorityMax = 253;

/// The header for a connection from `flow.saddr`:`flow.sport` to
/// `flow.daddr`:`flow.dport` (family 4 or 6), with `authority` as
/// PP2_TYPE_AUTHORITY when it is not empty and at most `kAuthorityMax`
/// bytes. Empty for a tuple of another family.
auto EncodeProxyV2(const Tuple& flow, std::string_view authority)
    -> std::vector<uint8_t>;

/// A header, read back: what a receiver of `EncodeProxyV2`'s bytes
/// learns. For tests, and for the conformance test's checks.
struct ProxyV2 {
  Tuple flow;
  std::string authority;
  /// The header's whole length, signature to the last TLV.
  size_t size = 0;
};

/// Reads a header at the start of `bytes`; nullopt when they do not
/// start with a whole version 2 PROXY header of an INET family.
auto DecodeProxyV2(std::span<const uint8_t> bytes) -> std::optional<ProxyV2>;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_PROXY_V2_H_
