/// @file drop_events.h
/// @brief The policy's drop events: read off the ring, named, kept.
///
/// docs/FWL_V04_SPEC.md § Drop events. A bundle whose zone says
/// `drop_events` -- an ordinary zone, whose program is XDP, or an
/// endpoints zone, whose programs are tc -- has those programs write a
/// record into `fwl_drop_events` for every packet a rule or the default
/// dropped, up to a rate. fd is the ring's one consumer: every turn of
/// its control loop it drains the ring, names each record -- the zone
/// from the manifest's `zone_ids`, the rule from the loaded rule table,
/// the interface (and for a tc record the endpoint) from its ifindex --
/// and keeps the most recent in memory, numbered, for `drops` (opcode
/// 29) to hand out. The dashboard and `show drops` read them on a
/// firewall; f-agent asks for them and puts pods on both ends
/// (docs/observability.md).
///
/// The record layout is `fwl/fwl/drop_abi.py`'s; `DecodeDropRecord`
/// refuses a record whose header does not say that layout, because a
/// changed layout read as this one is plausible wrong data.

#ifndef INCLUDE_F_DROP_EVENTS_H_
#define INCLUDE_F_DROP_EVENTS_H_

#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/bpf_loader.h"
#include "f/endpoints.h"

struct ring_buffer;

namespace f {

/// `drop_abi.MAGIC` ("FDRP"), `VERSION`, `SIZE` and `RULE_DEFAULT`.
/// Version 1 is version 2 with the policy id zeroed, and version 2 is
/// version 3 with the TCP flags not recorded; all three are read.
inline constexpr uint32_t kDropEventMagic = 0x46445250u;
inline constexpr uint16_t kDropEventVersion = 3;
/// The first version whose records carry the TCP flags byte.
inline constexpr uint16_t kDropEventVersionTcpFlags = 3;
/// `drop_abi.HOOK_*`: which program of the zone dropped the packet.
inline constexpr uint8_t kDropHookTcIngress = 1;
inline constexpr uint8_t kDropHookTcEgress = 2;
inline constexpr uint8_t kDropHookXdp = 3;
/// f-l7 refused a held flow: the record comes over f-l7's datagram
/// socket (f/l7/handoff.h), with the name after it.
inline constexpr uint8_t kDropHookL7 = 4;
/// An f-l7 record no rule decided: a pending cap, or no rules.
inline constexpr uint32_t kDropRuleL7Refused = 0xFFFFFFFEu;
/// The longest name an f-l7 record carries.
inline constexpr size_t kDropNameMax = 253;
inline constexpr uint16_t kDropEventVersionOldest = 1;
inline constexpr size_t kDropEventSize = 72;
inline constexpr uint32_t kDropRuleDefault = 0xFFFFFFFFu;

/// One record as the datapath wrote it.
struct DropRecord {
  uint64_t timestamp_ns = 0;
  uint32_t zone_id = 0;
  uint32_t rule_index = 0;
  uint32_t ifindex = 0;
  uint8_t hook = 0;
  uint8_t family = 0;
  uint8_t proto = 0;
  /// The TCP header's flags byte (0 unless TCP), and whether the record
  /// carries it at all: a version 1 or 2 record did not.
  uint8_t tcp_flags = 0;
  bool has_tcp_flags = false;
  uint16_t src_port = 0;
  uint16_t dst_port = 0;
  /// Network order; an IPv4 address in the first four bytes.
  uint8_t src[16] = {};
  uint8_t dst[16] = {};
  /// The first 32 bits of the SHA-256 of the policy text the dropping
  /// object was compiled from (`drop_abi.policy_id`); 0 when unknown.
  uint32_t policy_id = 0;
  /// An f-l7 record's name: the SNI, else the Host; empty otherwise.
  std::string name;
};

/// `drop_abi.policy_id`: the first 32 bits of a hex SHA-256, 0 for one
/// that is not one.
auto PolicyIdOf(std::string_view sha256_hex) -> uint32_t;

/// `drop_abi.tcp_flag_names`: a flags byte as the names of its set
/// bits in the header's bit order (fin, syn, rst, psh, ack, urg, ece,
/// cwr), comma-separated; empty for none.
auto TcpFlagNames(uint8_t flags) -> std::string;

/// Unpack one ring record, header first; the error names the mismatch.
auto DecodeDropRecord(std::span<const uint8_t> raw)
    -> std::expected<DropRecord, std::string>;

/// A record with its names: what `drops` answers.
struct DropEvent {
  /// fd's own numbering, from 1, so a reader can ask for what is new.
  uint64_t seq = 0;
  /// Wall-clock nanoseconds (the record's monotonic stamp, moved onto
  /// the wall clock when it was read).
  int64_t time_ns = 0;
  std::string zone;
  /// `xdp`, `tc_ingress`, `tc_egress` or `l7`.
  std::string hook;
  /// For an `l7` record, the name the flow opened with (the SNI, else
  /// the Host), when it was a valid one.
  std::string name;
  /// The rule's index in its block, or -1 for the block's default.
  int64_t rule_index = 0;
  /// The rule as the policy wrote it (`default drop` for the default),
  /// or empty when the loaded rule table does not have it.
  std::string rule;
  int line = 0;
  /// The file of a policy directory `line` is in; empty for one file.
  std::string file;
  /// The record's policy id, and whether it is the running bundle's:
  /// `match`, `differs` (the rule was not named: the running bundle's
  /// rule table is another compilation's) or `unknown` (either side
  /// has none).
  uint32_t policy_id = 0;
  std::string policy_match = "unknown";
  /// The interface the program ran on: its index, and its name when
  /// the index still resolves to one.
  uint32_t ifindex = 0;
  std::string interface;
  /// For a tc record, the endpoint the program ran for: its interface
  /// and identity, or empty and 0 when no attached endpoint has the
  /// ifindex any more. Empty for an XDP zone's record.
  std::string endpoint;
  uint32_t ident = 0;
  int family = 0;
  std::string proto;
  std::string src;
  std::string dst;
  uint16_t src_port = 0;
  uint16_t dst_port = 0;
  /// The TCP flags by name (`TcpFlagNames`), and whether the record
  /// carried them: an older bundle's record did not, and reads as
  /// "not recorded" rather than as a segment with no flags.
  std::string tcp_flags;
  bool has_tcp_flags = false;
};

/// The name of interface `ifindex`, or empty.
using IfNameFn = std::string (*)(uint32_t ifindex);

/// `if_indextoname`, as an `IfNameFn`.
auto KernelIfName(uint32_t ifindex) -> std::string;

/// Name `rec` against the running bundle and endpoints. `wall_minus_mono`
/// is the wall clock less CLOCK_MONOTONIC, in nanoseconds, at reading;
/// `ifname` resolves the record's interface.
auto NameDropRecord(const DropRecord& rec, const ZoneBundleHandles& bundle,
                    const EndpointMgr& endpoints, int64_t wall_minus_mono,
                    IfNameFn ifname = KernelIfName) -> DropEvent;

auto DropEventToJson(const DropEvent& ev) -> nlohmann::json;

/// The most recent drop events, numbered. Bounded: the oldest go first,
/// and how many went is counted, so a reader that fell behind is told.
class DropEventLog {
 public:
  explicit DropEventLog(size_t capacity = 2048) : capacity_(capacity) {}

  /// Keep `ev`, numbered next.
  auto Add(DropEvent ev) -> void;
  /// Up to `max` events numbered after `since`, oldest first.
  auto Since(uint64_t since, size_t max) const -> std::vector<DropEvent>;
  /// The number the next event will get.
  auto NextSeq() const -> uint64_t { return next_seq_; }
  /// Events let go to make room since fd started.
  auto Evicted() const -> uint64_t { return evicted_; }
  auto Size() const -> size_t { return events_.size(); }

 private:
  size_t capacity_;
  uint64_t next_seq_ = 1;
  uint64_t evicted_ = 0;
  std::deque<DropEvent> events_;
};

/// The ring's consumer. Bound to the running bundle's `fwl_drop_events`
/// by map id, so a reload that replaced the map is noticed even when
/// the new map's descriptor has the old one's number.
struct DropReader {
  struct ring_buffer* rb = nullptr;
  uint32_t map_id = 0;
  /// Records refused by DecodeDropRecord since fd started.
  uint64_t decode_errors = 0;
  /// Filled by the ring's callback during Drain.
  std::vector<DropRecord> pending;

  DropReader() = default;
  DropReader(const DropReader&) = delete;
  auto operator=(const DropReader&) -> DropReader& = delete;
  ~DropReader();

  /// Follow the map behind `map_fd` (-1: none). True when it is read.
  auto Bind(int map_fd) -> bool;
  /// Read whatever the ring holds into `pending`; the count read.
  auto Drain() -> size_t;
};

/// `drops`' answer: the events after `since` (at most `max`), the next
/// number to ask from, whether the running bundle records drops, its
/// `fwl_drop_stats` tally and what fd itself let go. A `since` past
/// every number this fd gave is a previous fd's: the answer starts from
/// the oldest event held.
auto DropEventsReply(const DropEventLog& log, uint64_t since, size_t max,
                     bool enabled, std::span<const uint64_t> stats,
                     uint64_t decode_errors) -> nlohmann::json;

}  // namespace f

#endif  // INCLUDE_F_DROP_EVENTS_H_
