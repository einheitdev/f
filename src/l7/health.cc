/// @file health.cc
/// @brief Whether f-l7 can do its work; see f/l7/health.h.

#include "f/l7/health.h"

#include <format>

namespace f::l7 {

auto HealthStateOf(const Health& h) -> HealthState {
  if (!h.connected) {
    return HealthState::kWaiting;
  }
  if (!h.failure.empty()) {
    return HealthState::kFailed;
  }
  if (!h.taken) {
    return HealthState::kConnected;
  }
  if (!h.workers_live || h.heartbeat_failed) {
    return HealthState::kFailed;
  }
  return HealthState::kWorking;
}

auto HealthStateName(HealthState s) -> std::string_view {
  switch (s) {
    case HealthState::kWaiting:
      return "waiting";
    case HealthState::kConnected:
      return "connected";
    case HealthState::kWorking:
      return "working";
    case HealthState::kFailed:
      return "failed";
  }
  return "failed";
}

auto HealthReason(const Health& h) -> std::string {
  switch (HealthStateOf(h)) {
    case HealthState::kWaiting:
      return "not connected to fwd's handoff socket";
    case HealthState::kConnected:
      return "connected to fwd; nothing handed over (no policy holds "
             "connections)";
    case HealthState::kWorking:
      return "deciding: rings drained, heartbeat written";
    case HealthState::kFailed:
      break;
  }
  if (!h.failure.empty()) {
    return h.failure;
  }
  if (h.heartbeat_failed) {
    return "the heartbeat cannot be written into fwl_l7_cfg";
  }
  return "a worker has not turned for a second";
}

auto HealthJson(const Health& h, int64_t now_s) -> nlohmann::json {
  HealthState s = HealthStateOf(h);
  return {{"at_s", now_s},
          {"state", HealthStateName(s)},
          {"ready",
           s == HealthState::kConnected || s == HealthState::kWorking},
          {"reason", HealthReason(h)}};
}

auto ProbeOf(std::string_view word) -> std::optional<Probe> {
  if (word == "ready") {
    return Probe::kReady;
  }
  if (word == "alive") {
    return Probe::kAlive;
  }
  return std::nullopt;
}

auto Judge(const nlohmann::json& stats, int64_t now_s, Probe probe)
    -> ProbeResult {
  if (!stats.is_object() || !stats.contains("at_s") ||
      !stats["at_s"].is_number_integer()) {
    return {false, "f-l7 has written no state yet"};
  }
  int64_t age = now_s - stats["at_s"].get<int64_t>();
  int64_t fresh = probe == Probe::kReady ? kReadyFreshS : kAliveFreshS;
  if (age > fresh) {
    return {false, std::format("f-l7's state is {} s old: it is not "
                               "turning", age)};
  }
  std::string state = stats.value("state", std::string("?"));
  std::string reason = stats.value("reason", std::string());
  if (probe == Probe::kAlive) {
    return {true, std::format("alive ({})", state)};
  }
  if (!stats.value("ready", false)) {
    return {false, std::format("f-l7 is {}: {}", state, reason)};
  }
  return {true, std::format("f-l7 is {}: {}", state, reason)};
}

}  // namespace f::l7
