/// @file bounds.h
/// @brief f-l7's fixed maximums (LAYER7_REDESIGN.md § 10, § 2.12).
///
/// Everything f-l7 reads is attacker-controlled, so every buffer and
/// count it keeps has a ceiling fixed here, never one derived from a
/// length the input states. The copy-side bounds the datapath enforces
/// are `include/f/l7_abi.h`'s; the two are held together below.

#ifndef INCLUDE_F_L7_BOUNDS_H_
#define INCLUDE_F_L7_BOUNDS_H_

#include <cstddef>
#include <cstdint>

#include "f/l7_abi.h"

namespace f::l7 {

/// The most bytes a TLS handshake message is gathered to: a
/// ClientHello over several records, 16 KiB of body.
inline constexpr size_t kTlsHandshakeMax = 16384;
/// A TLS record's payload, at most (RFC 8446 § 5.1).
inline constexpr size_t kTlsRecordMax = 16384;
/// A TLS record header.
inline constexpr size_t kTlsRecordHeader = 5;
/// The reassembly buffer: one maximal record and its header.
inline constexpr size_t kReassemblyMax = kTlsRecordMax + kTlsRecordHeader;
/// The buffer grows in steps of this, from the first byte placed.
inline constexpr size_t kReassemblyStep = 2048;
/// An HTTP/1 request head, its blank line included.
inline constexpr size_t kHttpHeadMax = 8192;
/// QUIC, phase 2: Initials gathered a flow, and CRYPTO bytes.
inline constexpr size_t kQuicInitialsMax = 4;
inline constexpr size_t kQuicCryptoMax = 16384;
/// A name (SNI, Host) as an `fqdn` table entry holds it.
inline constexpr size_t kNameMax = 253;
inline constexpr size_t kLabelMax = 63;
/// ALPN protocols kept from one ClientHello; more is malformed.
inline constexpr size_t kAlpnEntriesMax = 32;
/// One ALPN protocol name (RFC 7301 § 3.1: 1 to 255 bytes).
inline constexpr size_t kAlpnNameMax = 255;
/// `supported_versions` entries (RFC 8446 § 4.2.1: at most 254 bytes).
inline constexpr size_t kVersionsMax = 127;
/// Copies of one flow: while pending, and guarded after an allow.
inline constexpr size_t kPendingCopiesMax = kCopiesPending;
inline constexpr size_t kGuardCopiesMax = 128;
/// Held segment shapes a flow keeps: one per pending copy.
inline constexpr size_t kSegmentsMax = kPendingCopiesMax;
/// IP and TCP headers of one held segment: IPv4 with options (60) and
/// TCP with options (60).
inline constexpr size_t kHeaderMax = 120;
/// The largest packet the builders write: a copy's whole length.
inline constexpr size_t kPacketMax = kCopyMax;
/// § 2.12's defaults: the hello deadline, the pending caps, the stall
/// release and the heartbeat's period.
inline constexpr uint32_t kHelloTimeoutMs = 5000;
inline constexpr uint32_t kPerSourcePendingCap = 64;
inline constexpr uint32_t kGlobalPendingCap = 8192;
inline constexpr uint32_t kStallReleaseMs = 30;
inline constexpr uint32_t kHeartbeatPeriodMs = 100;
/// Flow records of allowed names (`l7_names = all`), a second per
/// zone at most, and the burst a zone may spend at once: a busy zone
/// does not flood fwd's flow log with them. The names of denied flows
/// are not counted against it.
inline constexpr uint32_t kAllowedNamesPerSecond = 100;

static_assert(kPendingCopiesMax + kGuardCopiesMax == kCopiesMax,
              "the datapath's copy cap is the pending and guard caps");
static_assert(kHttpHeadMax <= kReassemblyMax);
static_assert(kTlsHandshakeMax <= kReassemblyMax);

}  // namespace f::l7

#endif  // INCLUDE_F_L7_BOUNDS_H_
