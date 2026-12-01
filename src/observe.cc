/// @file observe.cc
/// @brief Reload outcomes and per-CPU tallies by name; see f/observe.h.

#include "f/observe.h"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <cmath>

namespace f {

auto RecordReload(ReloadStats& stats, const ReloadOutcome& outcome,
                  int64_t now_s) -> void {
  stats.last_attempt_s = now_s;
  if (outcome.kind == ReloadKind::kCompile) {
    ++stats.compiles;
    if (outcome.compile_failed) ++stats.compile_failed;
  }
  stats.last_compile_ms = outcome.compile_ms;
  stats.last_load_ms = outcome.load_ms;
  if (outcome.error.empty()) {
    ++stats.ok;
    stats.last_ok_s = now_s;
    stats.last_error.clear();
  } else {
    ++stats.failed;
    stats.last_error = outcome.error;
  }
}

auto ReloadStatsToJson(const ReloadStats& stats) -> nlohmann::json {
  // Milliseconds to one decimal: a reload is tens to thousands of them,
  // and more digits would only be noise from the clock.
  auto ms = [](double v) { return std::round(v * 10.0) / 10.0; };
  return {
      {"ok", stats.ok},
      {"failed", stats.failed},
      {"compiles", stats.compiles},
      {"compile_failed", stats.compile_failed},
      {"last_compile_ms", ms(stats.last_compile_ms)},
      {"last_load_ms", ms(stats.last_load_ms)},
      {"last_ok_s", stats.last_ok_s},
      {"last_attempt_s", stats.last_attempt_s},
      {"last_error", stats.last_error},
  };
}

auto NameSlots(std::span<const char* const> names,
               std::span<const uint64_t> values) -> nlohmann::json {
  nlohmann::json out = nlohmann::json::object();
  const size_t n = names.size() < values.size() ? names.size()
                                                : values.size();
  for (size_t i = 0; i < n; ++i) out[names[i]] = values[i];
  return out;
}

auto ReadPerCpuSlots(int fd) -> std::vector<uint64_t> {
  if (fd < 0) return {};
  struct bpf_map_info info = {};
  uint32_t len = sizeof(info);
  if (bpf_map_get_info_by_fd(fd, &info, &len) != 0 ||
      info.value_size != sizeof(uint64_t)) {
    return {};
  }
  const int ncpu = libbpf_num_possible_cpus();
  if (ncpu <= 0) return {};
  std::vector<uint64_t> per_cpu(static_cast<size_t>(ncpu));
  std::vector<uint64_t> out;
  out.reserve(info.max_entries);
  for (uint32_t slot = 0; slot < info.max_entries; ++slot) {
    uint64_t total = 0;
    if (bpf_map_lookup_elem(fd, &slot, per_cpu.data()) == 0) {
      for (uint64_t v : per_cpu) total += v;
    }
    out.push_back(total);
  }
  return out;
}

}  // namespace f
