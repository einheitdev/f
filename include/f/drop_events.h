/// @file drop_events.h
/// @brief The policy's drop events: read off the ring, named, kept.
///
/// docs/FWL_V04_SPEC.md § Drop events. A bundle whose endpoints zone
/// says `drop_events` has its tc programs write a record into
/// `fwl_drop_events` for every packet a rule or the default dropped, up
/// to a rate. fd is the ring's one consumer: every turn of its control
/// loop it drains the ring, names each record -- the zone from the
/// manifest's `zone_ids`, the rule from the loaded rule table, the
/// endpoint from its ifindex -- and keeps the most recent in memory,
/// numbered, for `drops` (opcode 29) to hand out. f-agent asks for them
/// and puts pods on both ends (docs/observability.md).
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
/// Version 1 is version 2 with the policy id zeroed; both are read.
inline constexpr uint32_t kDropEventMagic = 0x46445250u;
inline constexpr uint16_t kDropEventVersion = 2;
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
  uint16_t src_port = 0;
  uint16_t dst_port = 0;
  /// Network order; an IPv4 address in the first four bytes.
  uint8_t src[16] = {};
  uint8_t dst[16] = {};
  /// The first 32 bits of the SHA-256 of the policy text the dropping
  /// object was compiled from (`drop_abi.policy_id`); 0 when unknown.
  uint32_t policy_id = 0;
};

/// `drop_abi.policy_id`: the first 32 bits of a hex SHA-256, 0 for one
/// that is not one.
auto PolicyIdOf(std::string_view sha256_hex) -> uint32_t;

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
  /// `tc_ingress` or `tc_egress`.
  std::string hook;
  /// The rule's index in its block, or -1 for the block's default.
  int64_t rule_index = 0;
  /// The rule as the policy wrote it (`default drop` for the default),
  /// or empty when the loaded rule table does not have it.
  std::string rule;
  int line = 0;
  /// The record's policy id, and whether it is the running bundle's:
  /// `match`, `differs` (the rule was not named: the running bundle's
  /// rule table is another compilation's) or `unknown` (either side
  /// has none).
  uint32_t policy_id = 0;
  std::string policy_match = "unknown";
  /// The endpoint the program ran for: its interface and identity, or
  /// empty and 0 when no attached endpoint has the ifindex any more.
  uint32_t ifindex = 0;
  std::string endpoint;
  uint32_t ident = 0;
  int family = 0;
  std::string proto;
  std::string src;
  std::string dst;
  uint16_t src_port = 0;
  uint16_t dst_port = 0;
};

/// Name `rec` against the running bundle and endpoints. `wall_minus_mono`
/// is the wall clock less CLOCK_MONOTONIC, in nanoseconds, at reading.
auto NameDropRecord(const DropRecord& rec, const ZoneBundleHandles& bundle,
                    const EndpointMgr& endpoints, int64_t wall_minus_mono)
    -> DropEvent;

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
