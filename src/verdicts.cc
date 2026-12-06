/// @file verdicts.cc
/// @brief The verdict counters; see f/verdicts.h.

#include "f/verdicts.h"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <array>
#include <cstring>
#include <iterator>

namespace f {

namespace {

auto RowJson(const VerdictRow& row) -> nlohmann::json {
  return {{"packets", row.packets}, {"bytes", row.bytes}};
}

}  // namespace

auto SumVerdictRows(std::span<const uint8_t> per_cpu) -> VerdictRow {
  VerdictRow total;
  for (size_t off = 0; off + kVerdictRowSize <= per_cpu.size();
       off += kVerdictRowSize) {
    uint64_t packets = 0;
    uint64_t bytes = 0;
    std::memcpy(&packets, per_cpu.data() + off, sizeof(packets));
    std::memcpy(&bytes, per_cpu.data() + off + sizeof(packets),
                sizeof(bytes));
    total.packets += packets;
    total.bytes += bytes;
  }
  return total;
}

auto ReadVerdictRows(int fd) -> std::vector<VerdictRow> {
  if (fd < 0) return {};
  struct bpf_map_info info = {};
  uint32_t len = sizeof(info);
  if (bpf_map_get_info_by_fd(fd, &info, &len) != 0 ||
      info.value_size != kVerdictRowSize) {
    return {};
  }
  const int ncpu = libbpf_num_possible_cpus();
  if (ncpu <= 0) return {};
  std::vector<uint8_t> per_cpu(static_cast<size_t>(ncpu) *
                               kVerdictRowSize);
  std::vector<VerdictRow> out;
  out.reserve(info.max_entries);
  for (uint32_t slot = 0; slot < info.max_entries; ++slot) {
    VerdictRow row;
    if (bpf_map_lookup_elem(fd, &slot, per_cpu.data()) == 0) {
      row = SumVerdictRows(per_cpu);
    }
    out.push_back(row);
  }
  return out;
}

auto VerdictsToJson(std::span<const VerdictRow> rows) -> nlohmann::json {
  if (rows.empty()) return {{"enabled", false}};
  nlohmann::json out = {{"enabled", true}};
  std::array<VerdictRow, std::size(kVerdictNames)> named{};
  for (size_t i = 0; i < named.size(); ++i) {
    if (i < rows.size()) named[i] = rows[i];
    out[kVerdictNames[i]] = RowJson(named[i]);
  }
  // pass (0) and redirect (2) are what the program let through.
  out["allowed"] = RowJson({named[0].packets + named[2].packets,
                            named[0].bytes + named[2].bytes});
  out["dropped"] = RowJson(named[1]);
  return out;
}

}  // namespace f
