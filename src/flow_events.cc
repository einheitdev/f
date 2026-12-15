/// @file flow_events.cc
/// @brief The policy's flow records; see f/flow_events.h.

#include "f/flow_events.h"

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <cstring>
#include <format>
#include <utility>

#include "f/drop_events.h"

namespace f {

namespace {

template <typename T>
auto Read(const uint8_t* p) -> T {
  T v;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

auto AddressText(int family, const uint8_t* raw) -> std::string {
  char text[INET6_ADDRSTRLEN] = {};
  if (family == 4) {
    inet_ntop(AF_INET, raw, text, sizeof(text));
  } else if (family == 6) {
    inet_ntop(AF_INET6, raw, text, sizeof(text));
  }
  return text;
}

auto ProtoText(int family, uint8_t proto) -> std::string {
  if (family == 0) return "0";
  switch (proto) {
    case 1:
      return "icmp";
    case 6:
      return "tcp";
    case 17:
      return "udp";
    case 58:
      return "icmp6";
    default:
      return std::to_string(proto);
  }
}

auto OnRecord(void* ctx, void* data, size_t size) -> int {
  auto* reader = static_cast<FlowReader*>(ctx);
  auto rec = DecodeFlowRecord(
      std::span<const uint8_t>(static_cast<const uint8_t*>(data), size));
  if (rec) {
    reader->pending.push_back(*rec);
  } else {
    ++reader->decode_errors;
  }
  return 0;
}

}  // namespace

auto DecodeFlowRecord(std::span<const uint8_t> raw)
    -> std::expected<FlowRecord, std::string> {
  if (raw.size() < kFlowEventSize) {
    return std::unexpected(std::format(
        "flow record is {} bytes, ABI v{} needs {}", raw.size(),
        kFlowEventVersion, kFlowEventSize));
  }
  const uint8_t* p = raw.data();
  if (Read<uint32_t>(p) != kFlowEventMagic) {
    return std::unexpected(
        std::format("flow record magic {:#010x}", Read<uint32_t>(p)));
  }
  if (Read<uint16_t>(p + 4) != kFlowEventVersion) {
    return std::unexpected(
        std::format("flow record ABI version {}", Read<uint16_t>(p + 4)));
  }
  if (Read<uint16_t>(p + 6) != kFlowEventSize) {
    return std::unexpected(std::format("flow record declares {} bytes",
                                       Read<uint16_t>(p + 6)));
  }
  FlowRecord r;
  r.timestamp_ns = Read<uint64_t>(p + 8);
  r.zone_id = Read<uint32_t>(p + 16);
  r.rule_index = Read<uint32_t>(p + 20);
  r.ifindex = Read<uint32_t>(p + 24);
  r.hook = p[28];
  r.family = p[29];
  r.proto = p[30];
  r.flags = p[31];
  r.src_port = Read<uint16_t>(p + 32);
  r.dst_port = Read<uint16_t>(p + 34);
  std::memcpy(r.src, p + 36, 16);
  std::memcpy(r.dst, p + 52, 16);
  std::memcpy(r.svc, p + 68, 16);
  r.svc_port = Read<uint16_t>(p + 84);
  r.policy_id = Read<uint32_t>(p + 88);
  return r;
}

auto NameFlowRecord(const FlowRecord& rec, const ZoneBundleHandles& bundle,
                    const EndpointMgr& endpoints, int64_t wall_minus_mono)
    -> FlowEvent {
  FlowEvent ev;
  ev.time_ns = static_cast<int64_t>(rec.timestamp_ns) + wall_minus_mono;
  ev.zone = std::format("{:#010x}", rec.zone_id);
  for (const auto& [name, id] : bundle.endpoint_zone_ids) {
    if (id == rec.zone_id) ev.zone = name;
  }
  const bool l7 = rec.hook == kFlowHookL7;
  if (l7) {
    // f-l7 holds in an @xdp zone too, whose ids are the bundle's.
    for (const auto& [name, id] : bundle.zone_ids) {
      if (id == rec.zone_id) ev.zone = name;
    }
  }
  ev.hook = rec.hook == kFlowHookTcIngress  ? "tc_ingress"
            : rec.hook == kFlowHookTcEgress ? "tc_egress"
            : l7                            ? "l7"
                                            : std::to_string(rec.hook);
  ev.name = rec.name;
  const bool is_default = rec.rule_index == kFlowRuleDefault;
  ev.rule_index = is_default ? int64_t{-1}
                             : static_cast<int64_t>(rec.rule_index);
  ev.policy_id = rec.policy_id;
  const uint32_t running = bundle.policy_source.known
                               ? PolicyIdOf(bundle.policy_source.sha256)
                               : 0;
  if (rec.policy_id != 0 && running != 0) {
    ev.policy_match = rec.policy_id == running ? "match" : "differs";
  }
  // A record of another compilation names a rule of ITS rule table.
  const bool other = ev.policy_match == "differs";
  // f-l7's: a rule of the zone's @xdp block, or of its endpoints
  // block's @tc_ingress, where the park is.
  auto name_l7 = [&](const ZoneRules& rules) {
    if (is_default) {
      ev.rule = "default " + rules.default_action.action;
      ev.line = rules.default_action.line;
      ev.file = rules.default_action.file;
      return;
    }
    for (const auto& r : rules.rules) {
      if (r.log_rule_index == static_cast<int>(rec.rule_index)) {
        ev.rule = r.text;
        ev.line = r.line;
        ev.file = r.file;
      }
    }
  };
  for (const auto& p : bundle.programs) {
    if (other || !l7) break;
    if (p.zone == ev.zone) name_l7(p.rules);
  }
  for (const auto& p : bundle.endpoint_programs) {
    if (other || !l7) break;
    if (p.zone == ev.zone && p.hook == L7ParkHook(bundle, p.zone)) {
      name_l7(p.rules);
    }
  }
  for (const auto& p : bundle.endpoint_programs) {
    if (other || l7) break;
    if (p.zone != ev.zone || TcHookName(p.hook) != ev.hook) continue;
    if (is_default) {
      ev.rule = "default allow";
      ev.line = p.rules.default_action.line;
      ev.file = p.rules.default_action.file;
      continue;
    }
    for (const auto& r : p.rules.rules) {
      if (r.log_rule_index == static_cast<int>(rec.rule_index)) {
        ev.rule = r.text;
        ev.line = r.line;
        ev.file = r.file;
      }
    }
  }
  ev.ifindex = rec.ifindex;
  for (const auto& [name, e] : endpoints.endpoints) {
    if (e.ifindex == static_cast<int>(rec.ifindex)) {
      ev.endpoint = name;
      ev.ident = e.ident;
    }
  }
  ev.family = rec.family;
  ev.proto = ProtoText(rec.family, rec.proto);
  ev.src = AddressText(rec.family, rec.src);
  ev.dst = AddressText(rec.family, rec.dst);
  ev.src_port = rec.src_port;
  ev.dst_port = rec.dst_port;
  if ((rec.flags & kFlowFlagService) != 0) {
    const auto addr = AddressText(rec.family, rec.svc);
    ev.service = rec.family == 6
                     ? std::format("[{}]:{}", addr, rec.svc_port)
                     : std::format("{}:{}", addr, rec.svc_port);
  }
  return ev;
}

auto FlowEventToJson(const FlowEvent& ev) -> nlohmann::json {
  return {
      {"seq", ev.seq},
      {"time_ns", ev.time_ns},
      {"zone", ev.zone},
      {"hook", ev.hook},
      {"name", ev.name},
      {"rule_index", ev.rule_index},
      {"rule", ev.rule},
      {"line", ev.line},
      {"file", ev.file},
      {"policy_id", ev.policy_id},
      {"policy_match", ev.policy_match},
      {"ifindex", ev.ifindex},
      {"endpoint", ev.endpoint},
      {"ident", ev.ident},
      {"family", ev.family},
      {"proto", ev.proto},
      {"src", ev.src},
      {"dst", ev.dst},
      {"src_port", ev.src_port},
      {"dst_port", ev.dst_port},
      {"service", ev.service},
  };
}

auto FlowEventLog::Add(FlowEvent ev) -> void {
  ev.seq = next_seq_++;
  events_.push_back(std::move(ev));
  while (events_.size() > capacity_) {
    events_.pop_front();
    ++evicted_;
  }
}

auto FlowEventLog::Since(uint64_t since, size_t max) const
    -> std::vector<FlowEvent> {
  std::vector<FlowEvent> out;
  for (const auto& ev : events_) {
    if (ev.seq <= since) continue;
    if (out.size() >= max) break;
    out.push_back(ev);
  }
  return out;
}

FlowReader::~FlowReader() {
  if (rb != nullptr) ring_buffer__free(rb);
}

auto FlowReader::Bind(int map_fd) -> bool {
  uint32_t id = 0;
  if (map_fd >= 0) {
    struct bpf_map_info info = {};
    uint32_t len = sizeof(info);
    if (bpf_map_get_info_by_fd(map_fd, &info, &len) == 0) id = info.id;
  }
  if (id == map_id && (rb != nullptr || id == 0)) return rb != nullptr;
  if (rb != nullptr) {
    ring_buffer__free(rb);
    rb = nullptr;
  }
  map_id = 0;
  if (id == 0) return false;
  rb = ring_buffer__new(map_fd, OnRecord, this, nullptr);
  if (rb == nullptr) return false;
  map_id = id;
  return true;
}

auto FlowReader::Drain() -> size_t {
  if (rb == nullptr) return 0;
  const int n = ring_buffer__consume(rb);
  return n > 0 ? static_cast<size_t>(n) : 0;
}

auto FlowEventsReply(const FlowEventLog& log, uint64_t since, size_t max,
                     bool enabled, std::span<const uint64_t> stats,
                     uint64_t decode_errors) -> nlohmann::json {
  // A reader ahead of every number fd has given asked a previous fd.
  if (since >= log.NextSeq()) since = 0;
  nlohmann::json events = nlohmann::json::array();
  const auto rows = log.Since(since, max);
  for (const auto& ev : rows) events.push_back(FlowEventToJson(ev));
  nlohmann::json tally = nlohmann::json::object();
  static constexpr const char* kNames[] = {"recorded", "suppressed", "lost",
                                           "unsampled"};
  for (size_t i = 0; i < stats.size() && i < std::size(kNames); ++i) {
    tally[kNames[i]] = stats[i];
  }
  const uint64_t next = rows.empty() ? log.NextSeq() - 1 : rows.back().seq;
  return {
      {"enabled", enabled},
      {"events", events},
      {"next", next},
      {"stats", tally},
      {"evicted", log.Evicted()},
      {"decode_errors", decode_errors},
  };
}

}  // namespace f
