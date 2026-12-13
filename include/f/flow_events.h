/// @file flow_events.h
/// @brief The policy's flow records: read off the ring, named, kept.
///
/// docs/FWL_V04_SPEC.md § Flow records. A bundle whose endpoints zone
/// says `flow_records` has its tc programs write a record into
/// `fwl_flow_events` for every flow a rule or the default admits as it
/// opens -- the packet whose admission makes the flow's conntrack
/// entry -- of the flows its sample keeps, up to a rate. fd is the
/// ring's one consumer, as it is the drop ring's (f/drop_events.h):
/// every turn of its control loop it drains the ring, names each record
/// -- the zone from the manifest's `zone_ids`, the admitting rule from
/// the loaded rule table, the endpoint from its ifindex -- and keeps the
/// most recent in memory, numbered, for `flows` (opcode 30) to hand
/// out. f-agent asks for them and puts pods and Services on both ends
/// (docs/observability.md).
///
/// The record layout is `fwl/fwl/flow_abi.py`'s; `DecodeFlowRecord`
/// refuses a record whose header does not say that layout.

#ifndef INCLUDE_F_FLOW_EVENTS_H_
#define INCLUDE_F_FLOW_EVENTS_H_

#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <span>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/bpf_loader.h"
#include "f/endpoints.h"

struct ring_buffer;

namespace f {

/// `flow_abi.MAGIC` ("FFLW"), `VERSION`, `SIZE`, `RULE_DEFAULT` and
/// `FLAG_SERVICE`.
inline constexpr uint32_t kFlowEventMagic = 0x46464C57u;
inline constexpr uint16_t kFlowEventVersion = 1;
inline constexpr size_t kFlowEventSize = 96;
inline constexpr uint32_t kFlowRuleDefault = 0xFFFFFFFFu;
inline constexpr uint8_t kFlowFlagService = 0x01;
/// `tc_ingress` and `tc_egress`, as the datapath writes them.
inline constexpr uint8_t kFlowHookTcIngress = 1;
inline constexpr uint8_t kFlowHookTcEgress = 2;
/// f-l7 allowed the flow by its name, in a zone that says `l7_names =
/// all`: a record fwd makes of f-l7's name notice (f/l7/report.h), not
/// one off the ring. Its rule is the one f-l7 decided by.
inline constexpr uint8_t kFlowHookL7 = 4;

/// One record as the datapath wrote it.
struct FlowRecord {
  uint64_t timestamp_ns = 0;
  uint32_t zone_id = 0;
  uint32_t rule_index = 0;
  uint32_t ifindex = 0;
  uint8_t hook = 0;
  uint8_t family = 0;
  uint8_t proto = 0;
  uint8_t flags = 0;
  uint16_t src_port = 0;
  uint16_t dst_port = 0;
  /// Network order; an IPv4 address in the first four bytes.
  uint8_t src[16] = {};
  uint8_t dst[16] = {};
  /// The Service frontend the flow was addressed to, when `flags` says.
  uint8_t svc[16] = {};
  uint16_t svc_port = 0;
  uint32_t policy_id = 0;
  /// An `l7` record's name: the SNI, else the Host.
  std::string name;
};

/// Unpack one ring record, header first; the error names the mismatch.
auto DecodeFlowRecord(std::span<const uint8_t> raw)
    -> std::expected<FlowRecord, std::string>;

/// A record with its names: what `flows` answers.
struct FlowEvent {
  /// fd's own numbering, from 1, so a reader can ask for what is new.
  uint64_t seq = 0;
  /// Wall-clock nanoseconds.
  int64_t time_ns = 0;
  std::string zone;
  /// `tc_ingress`, `tc_egress`, or `l7` for a flow f-l7 allowed by
  /// its name.
  std::string hook;
  /// For an `l7` record, the name f-l7 allowed the flow by (the SNI,
  /// else the Host); empty otherwise.
  std::string name;
  /// The admitting rule's index in its block, or -1 for the default.
  int64_t rule_index = 0;
  /// The rule as the policy wrote it (`default allow` for the default),
  /// or empty when the loaded rule table does not have it.
  std::string rule;
  int line = 0;
  /// The file of a policy directory `line` is in; empty for one file.
  std::string file;
  /// As a drop event's: `match`, `differs` or `unknown`.
  uint32_t policy_id = 0;
  std::string policy_match = "unknown";
  /// The endpoint the program ran for, or empty and 0 when no attached
  /// endpoint has the ifindex any more.
  uint32_t ifindex = 0;
  std::string endpoint;
  uint32_t ident = 0;
  int family = 0;
  std::string proto;
  std::string src;
  std::string dst;
  uint16_t src_port = 0;
  uint16_t dst_port = 0;
  /// The frontend, `addr:port` (`[addr]:port` for IPv6); empty for a
  /// flow addressed to no Service.
  std::string service;
};

/// Name `rec` against the running bundle and endpoints. `wall_minus_mono`
/// is the wall clock less CLOCK_MONOTONIC, in nanoseconds, at reading.
auto NameFlowRecord(const FlowRecord& rec, const ZoneBundleHandles& bundle,
                    const EndpointMgr& endpoints, int64_t wall_minus_mono)
    -> FlowEvent;

auto FlowEventToJson(const FlowEvent& ev) -> nlohmann::json;

/// The most recent flow records, numbered; bounded as DropEventLog is.
class FlowEventLog {
 public:
  explicit FlowEventLog(size_t capacity = 4096) : capacity_(capacity) {}

  /// Keep `ev`, numbered next.
  auto Add(FlowEvent ev) -> void;
  /// Up to `max` events numbered after `since`, oldest first.
  auto Since(uint64_t since, size_t max) const -> std::vector<FlowEvent>;
  /// The number the next event will get.
  auto NextSeq() const -> uint64_t { return next_seq_; }
  /// Events let go to make room since fd started.
  auto Evicted() const -> uint64_t { return evicted_; }
  auto Size() const -> size_t { return events_.size(); }

 private:
  size_t capacity_;
  uint64_t next_seq_ = 1;
  uint64_t evicted_ = 0;
  std::deque<FlowEvent> events_;
};

/// The ring's consumer, bound to the running bundle's `fwl_flow_events`
/// by map id, as DropReader is to the drop ring.
struct FlowReader {
  struct ring_buffer* rb = nullptr;
  uint32_t map_id = 0;
  /// Records refused by DecodeFlowRecord since fd started.
  uint64_t decode_errors = 0;
  /// Filled by the ring's callback during Drain.
  std::vector<FlowRecord> pending;

  FlowReader() = default;
  FlowReader(const FlowReader&) = delete;
  auto operator=(const FlowReader&) -> FlowReader& = delete;
  ~FlowReader();

  /// Follow the map behind `map_fd` (-1: none). True when it is read.
  auto Bind(int map_fd) -> bool;
  /// Read whatever the ring holds into `pending`; the count read.
  auto Drain() -> size_t;
};

/// `flows`' answer: the events after `since` (at most `max`), the next
/// number to ask from, whether the running bundle records flows (by its
/// tc programs, or by f-l7's names in a zone with `l7_names = all`), its
/// `fwl_flow_stats` tally (recorded, suppressed, lost, unsampled) and
/// what fd itself let go.
auto FlowEventsReply(const FlowEventLog& log, uint64_t since, size_t max,
                     bool enabled, std::span<const uint64_t> stats,
                     uint64_t decode_errors) -> nlohmann::json;

}  // namespace f

#endif  // INCLUDE_F_FLOW_EVENTS_H_
