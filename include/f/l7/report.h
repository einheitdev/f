/// @file report.h
/// @brief What f-l7 tells fwd besides its drop events: its counters,
/// once a second, and the names of the flows it decides
/// (LAYER7_PHASE1.md milestone 8, LAYER7_REDESIGN.md § 7).
///
/// All of it goes over the datagram socket fwd hands f-l7 for the drop
/// events (f/l7/handoff.h). A drop event starts with its own magic,
/// "FDRP"; the other two are tagged by their first four bytes, and the
/// rest is a JSON document:
///
///  - "FL7S", the report: `{v, ts_ns, pid, workers, policy_id, zones,
///    counters: {<name>: n}, limits: {per_source, global,
///    hello_timeout_ms, stall_ms}}`. fwd keeps the last two, which is
///    what `show l7` reads, rates included.
///  - "FL7N", a decided flow's name: `{v, ts_ns, verdict: allow |
///    deny, zone_id, rule, block_rule, ifindex, policy_id, name, key:
///    {family, src, dst, sport, dport}, wire: {...}}`. `block_rule`
///    is the deciding rule's index in its block, null for the
///    default. `key` is the flow as conntrack keys it (after the
///    block's rewrites), `wire` as the client sent it. Sent for
///    every denied flow with a name, and for an allowed one only
///    where the zone says `l7_names = all` (decision 3): names of
///    allowed flows are not kept unless the policy asks. fwd keeps an
///    allowed one as a flow record too (opcode 30), which is why f-l7
///    sends at most `kAllowedNamesPerSecond` of them a second per
///    zone.
///  - "FL7T", the tables f-l7 holds: `{v, delta, generation, resync,
///    acks}`. Sent once a handoff is taken, when a table delta is
///    refused (`resync` true), and (`acks`: kTablesAckVersion) after
///    every table update it takes: `delta` is the delta format f-l7
///    reads (f/l7/table_delta.h), and fwd sends deltas only to an f-l7
///    that said so; `generation` is the table generation it holds, the
///    ruleset and tables it decides by from then on; `resync` asks for
///    every table whole. fwd says the generation f-l7 holds in its
///    status only for an f-l7 that says `acks` (one before says it at
///    a handoff alone), and the agent's /status waits for it before it
///    says a version with rules by name in force.
///
/// A datagram nobody recognises is counted and dropped by fwd: an
/// f-l7 newer than its fwd may say more than fwd reads.

#ifndef INCLUDE_F_L7_REPORT_H_
#define INCLUDE_F_L7_REPORT_H_

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/l7_abi.h"

namespace f::l7 {

inline constexpr std::string_view kReportTag = "FL7S";
inline constexpr std::string_view kNameTag = "FL7N";
inline constexpr std::string_view kTablesTag = "FL7T";
inline constexpr int kReportVersion = 1;
/// "FL7T" `acks`: f-l7 says the generation it holds after every table
/// update it takes, not only at a handoff.
inline constexpr int kTablesAckVersion = 1;
/// One datagram's most: a report is under a kilobyte, a name notice
/// a few hundred bytes.
inline constexpr size_t kDatagramMax = 4096;

/// What one datagram from f-l7 is.
enum class Datagram : uint8_t {
  kDrop,
  kReport,
  kName,
  kTables,
  kUnknown,
};

/// By its first four bytes.
auto DatagramOf(std::span<const uint8_t> bytes) -> Datagram;

/// `doc` behind `tag`, as one datagram.
auto EncodeTagged(std::string_view tag, const nlohmann::json& doc)
    -> std::vector<uint8_t>;

/// The document behind a tagged datagram's tag. Refuses one that is
/// not JSON, not an object, or of another version.
auto DecodeTagged(std::span<const uint8_t> bytes)
    -> std::expected<nlohmann::json, std::string>;

/// A decided flow's name, for fwd.
struct NameNotice {
  uint64_t ts_ns = 0;
  bool allowed = false;
  uint32_t zone_id = 0;
  /// `l7_rule`, the deciding entry's position in the zone's ruleset.
  uint8_t rule = kRuleNone;
  uint32_t policy_id = 0;
  /// The deciding rule's index in its block, as drop events name it;
  /// nullopt for the block's default.
  std::optional<uint32_t> block_rule;
  /// The interface the flow came in on.
  uint32_t ifindex = 0;
  Tuple key;
  Tuple wire;
  /// The flow's protocol: TCP, or UDP for QUIC.
  uint8_t proto = kIpProtoTcp;
  std::string name;
};

/// A tuple as the report writes it: `{family, src, dst, sport,
/// dport}`, the addresses as text.
auto TupleJson(const Tuple& tuple) -> nlohmann::json;

/// The notice's document (`EncodeTagged(kNameTag, ...)` sends it).
auto NameNoticeJson(const NameNotice& notice) -> nlohmann::json;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_REPORT_H_
