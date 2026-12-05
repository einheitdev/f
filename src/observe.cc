/// @file observe.cc
/// @brief Reload outcomes and per-CPU tallies by name; see f/observe.h.

#include "f/observe.h"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <unistd.h>

#include <cmath>
#include <filesystem>
#include <fstream>
#include <sstream>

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

auto ParseProcStat(std::string_view stat, long ticks, long page,
                   double btime_s) -> ProcessFacts {
  ProcessFacts out;
  // The command name is in parentheses and may hold spaces or ')':
  // the fields start after the last ')'.
  const auto close = stat.rfind(')');
  if (close == std::string_view::npos || ticks <= 0 || page <= 0) {
    return out;
  }
  std::istringstream in{std::string(stat.substr(close + 1))};
  std::vector<std::string> fields;
  for (std::string f; in >> f;) fields.push_back(f);
  // fields[0] is the state, field 3 of proc(5): field N is fields[N-3].
  auto at = [&](size_t n) -> double {
    if (n < 3 || n - 3 >= fields.size()) return 0;
    try {
      return std::stod(fields[n - 3]);
    } catch (...) {
      return 0;
    }
  };
  if (fields.size() < 22) return out;
  out.cpu_seconds = (at(14) + at(15)) / static_cast<double>(ticks);
  if (btime_s > 0) {
    out.start_time_s = btime_s + at(22) / static_cast<double>(ticks);
  }
  out.virtual_bytes = static_cast<uint64_t>(at(23));
  out.resident_bytes = static_cast<uint64_t>(at(24)) *
                       static_cast<uint64_t>(page);
  return out;
}

auto SelfProcessJson() -> nlohmann::json {
  std::ifstream stat_file("/proc/self/stat");
  std::stringstream stat;
  stat << stat_file.rdbuf();
  double btime = 0;
  std::ifstream proc_stat("/proc/stat");
  for (std::string line; std::getline(proc_stat, line);) {
    if (line.rfind("btime ", 0) == 0) {
      try {
        btime = std::stod(line.substr(6));
      } catch (...) {
        btime = 0;
      }
      break;
    }
  }
  auto facts = ParseProcStat(stat.str(), sysconf(_SC_CLK_TCK),
                             sysconf(_SC_PAGESIZE), btime);
  std::error_code ec;
  int64_t fds = 0;
  for (auto it = std::filesystem::directory_iterator("/proc/self/fd", ec);
       !ec && it != std::filesystem::directory_iterator(); it.increment(ec)) {
    ++fds;
  }
  facts.open_fds = ec ? -1 : fds;
  nlohmann::json j;
  j["cpu_seconds"] = facts.cpu_seconds;
  j["resident_bytes"] = facts.resident_bytes;
  j["virtual_bytes"] = facts.virtual_bytes;
  j["start_time_s"] = facts.start_time_s;
  j["open_fds"] = facts.open_fds;
  return j;
}

}  // namespace f
