/// @file drop_events.cc
/// @brief The policy's drop events; see f/drop_events.h.

#include "f/drop_events.h"

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <cstring>
#include <format>
#include <utility>

namespace f {

namespace {

auto ReadU16(const uint8_t* p) -> uint16_t {
  uint16_t v;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

auto ReadU32(const uint8_t* p) -> uint32_t {
  uint32_t v;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

auto ReadU64(const uint8_t* p) -> uint64_t {
  uint64_t v;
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
  auto* reader = static_cast<DropReader*>(ctx);
  auto rec = DecodeDropRecord(
      std::span<const uint8_t>(static_cast<const uint8_t*>(data), size));
  if (rec) {
    reader->pending.push_back(*rec);
  } else {
    ++reader->decode_errors;
  }
  return 0;
}

}  // namespace

auto DecodeDropRecord(std::span<const uint8_t> raw)
    -> std::expected<DropRecord, std::string> {
  if (raw.size() < kDropEventSize) {
    return std::unexpected(std::format(
        "drop event is {} bytes, ABI v{} needs {}", raw.size(),
        kDropEventVersion, kDropEventSize));
  }
  const uint8_t* p = raw.data();
  if (ReadU32(p) != kDropEventMagic) {
    return std::unexpected(std::format("drop event magic {:#010x}",
                                       ReadU32(p)));
  }
  const uint16_t version = ReadU16(p + 4);
  if (version < kDropEventVersionOldest || version > kDropEventVersion) {
    return std::unexpected(
        std::format("drop event ABI version {}", version));
  }
  if (ReadU16(p + 6) != kDropEventSize) {
    return std::unexpected(std::format("drop event declares {} bytes",
                                       ReadU16(p + 6)));
  }
  DropRecord r;
  r.timestamp_ns = ReadU64(p + 8);
  r.zone_id = ReadU32(p + 16);
  r.rule_index = ReadU32(p + 20);
  r.ifindex = ReadU32(p + 24);
  r.hook = p[28];
  r.family = p[29];
  r.proto = p[30];
  r.src_port = ReadU16(p + 32);
  r.dst_port = ReadU16(p + 34);
  std::memcpy(r.src, p + 36, 16);
  std::memcpy(r.dst, p + 52, 16);
  // Version 1 padded these four bytes with zeros.
  r.policy_id = version >= 2 ? ReadU32(p + 68) : 0;
  return r;
}

auto PolicyIdOf(std::string_view sha256_hex) -> uint32_t {
  // 32 bits: the digest's first eight hex digits.
  constexpr size_t kDigits = 8;
  if (sha256_hex.size() < kDigits) {
    return 0;
  }
  uint32_t out = 0;
  for (char c : sha256_hex.substr(0, kDigits)) {
    uint32_t nibble = 0;
    if (c >= '0' && c <= '9') {
      nibble = static_cast<uint32_t>(c - '0');
    } else if (c >= 'a' && c <= 'f') {
      nibble = static_cast<uint32_t>(c - 'a' + 10);
    } else if (c >= 'A' && c <= 'F') {
      nibble = static_cast<uint32_t>(c - 'A' + 10);
    } else {
      return 0;
    }
    out = (out << 4) | nibble;
  }
  return out;
}

auto NameDropRecord(const DropRecord& rec, const ZoneBundleHandles& bundle,
                    const EndpointMgr& endpoints, int64_t wall_minus_mono)
    -> DropEvent {
  DropEvent ev;
  ev.time_ns = static_cast<int64_t>(rec.timestamp_ns) + wall_minus_mono;
  ev.zone = std::format("{:#010x}", rec.zone_id);
  for (const auto& [name, id] : bundle.endpoint_zone_ids) {
    if (id == rec.zone_id) ev.zone = name;
  }
  ev.hook = rec.hook == 1   ? "tc_ingress"
            : rec.hook == 2 ? "tc_egress"
                            : std::to_string(rec.hook);
  const bool is_default = rec.rule_index == kDropRuleDefault;
  ev.rule_index = is_default ? int64_t{-1}
                             : static_cast<int64_t>(rec.rule_index);
  ev.policy_id = rec.policy_id;
  const uint32_t running = bundle.policy_source.known
                               ? PolicyIdOf(bundle.policy_source.sha256)
                               : 0;
  if (rec.policy_id != 0 && running != 0) {
    ev.policy_match = rec.policy_id == running ? "match" : "differs";
  }
  // A record of another compilation names a rule of ITS rule table:
  // naming it from the running bundle's would name the wrong rule.
  const bool other = ev.policy_match == "differs";
  for (const auto& p : bundle.endpoint_programs) {
    if (other) break;
    if (p.zone != ev.zone || TcHookName(p.hook) != ev.hook) continue;
    if (is_default) {
      ev.rule = "default drop";
      ev.line = p.rules.default_action.line;
      continue;
    }
    for (const auto& r : p.rules.rules) {
      if (r.log_rule_index == static_cast<int>(rec.rule_index)) {
        ev.rule = r.text;
        ev.line = r.line;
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
  return ev;
}

auto DropEventToJson(const DropEvent& ev) -> nlohmann::json {
  return {
      {"seq", ev.seq},
      {"time_ns", ev.time_ns},
      {"zone", ev.zone},
      {"hook", ev.hook},
      {"rule_index", ev.rule_index},
      {"rule", ev.rule},
      {"line", ev.line},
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
  };
}

auto DropEventLog::Add(DropEvent ev) -> void {
  ev.seq = next_seq_++;
  events_.push_back(std::move(ev));
  while (events_.size() > capacity_) {
    events_.pop_front();
    ++evicted_;
  }
}

auto DropEventLog::Since(uint64_t since, size_t max) const
    -> std::vector<DropEvent> {
  std::vector<DropEvent> out;
  for (const auto& ev : events_) {
    if (ev.seq <= since) continue;
    if (out.size() >= max) break;
    out.push_back(ev);
  }
  return out;
}

DropReader::~DropReader() {
  if (rb != nullptr) ring_buffer__free(rb);
}

auto DropReader::Bind(int map_fd) -> bool {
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

auto DropReader::Drain() -> size_t {
  if (rb == nullptr) return 0;
  const int n = ring_buffer__consume(rb);
  return n > 0 ? static_cast<size_t>(n) : 0;
}

auto DropEventsReply(const DropEventLog& log, uint64_t since, size_t max,
                     bool enabled, std::span<const uint64_t> stats,
                     uint64_t decode_errors) -> nlohmann::json {
  // A reader ahead of every number fd has given asked a previous fd:
  // this one starts again from what it holds.
  if (since >= log.NextSeq()) since = 0;
  nlohmann::json events = nlohmann::json::array();
  const auto rows = log.Since(since, max);
  for (const auto& ev : rows) events.push_back(DropEventToJson(ev));
  nlohmann::json tally = nlohmann::json::object();
  static constexpr const char* kNames[] = {"recorded", "suppressed", "lost"};
  for (size_t i = 0; i < stats.size() && i < std::size(kNames); ++i) {
    tally[kNames[i]] = stats[i];
  }
  // Where to ask from next: past what was handed out, or, with nothing
  // new, the end of what fd holds.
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
