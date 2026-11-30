/// @file services.cc
/// @brief The selection table fd derives per service. See f/services.h.

#include "f/services.h"

#include <arpa/inet.h>

#include <bpf/bpf.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

namespace f {

namespace {

// Every chain starts from the golden ratio, so a zero input does not
// hash to zero. fwl/fwl/service_lb.py SEED.
constexpr uint32_t kSeed = 0x9E3779B9u;

class BpfSvcLbMap : public SvcLbMap {
 public:
  explicit BpfSvcLbMap(int fd) : fd_(fd) {}

  auto Write(uint32_t number, const std::vector<uint8_t>& value)
      -> std::optional<std::string> override {
    if (bpf_map_update_elem(fd_, &number, value.data(), BPF_ANY) != 0) {
      return std::string(std::strerror(errno));
    }
    return std::nullopt;
  }

  auto Erase(uint32_t number) -> std::optional<std::string> override {
    if (bpf_map_delete_elem(fd_, &number) != 0 && errno != ENOENT) {
      return std::string(std::strerror(errno));
    }
    return std::nullopt;
  }

  auto Numbers() const
      -> std::expected<std::set<uint32_t>, std::string> override {
    std::set<uint32_t> out;
    uint32_t key = 0;
    uint32_t next = 0;
    bool have = false;
    while (bpf_map_get_next_key(fd_, have ? &key : nullptr, &next) == 0) {
      out.insert(next);
      key = next;
      have = true;
    }
    if (errno != ENOENT) {
      return std::unexpected(std::string(std::strerror(errno)));
    }
    return out;
  }

 private:
  int fd_;
};

}  // namespace

auto SvcMix32(uint32_t h) -> uint32_t {
  h ^= h >> 16;
  h *= 0x85EBCA6Bu;
  h ^= h >> 13;
  h *= 0xC2B2AE35u;
  h ^= h >> 16;
  return h;
}

auto SvcScore(uint32_t slot, const SvcBackend& backend) -> uint32_t {
  uint32_t h = SvcMix32(kSeed ^ slot);
  h = SvcMix32(h ^ backend.ip);
  return SvcMix32(h ^ backend.port);
}

auto SvcFlowHash(uint32_t src, uint32_t dst, uint16_t sport,
                 uint16_t dport, uint8_t proto, bool affinity)
    -> uint32_t {
  uint32_t h = SvcMix32(kSeed ^ src);
  h = SvcMix32(h ^ dst);
  const uint32_t sp = affinity ? 0 : sport;
  h = SvcMix32(h ^ ((sp << 16) | dport));
  return SvcMix32(h ^ proto);
}

auto SvcPopulation(std::vector<SvcBackend> backends, uint32_t slots)
    -> std::vector<SvcBackend> {
  std::sort(backends.begin(), backends.end());
  backends.erase(std::unique(backends.begin(), backends.end()),
                 backends.end());
  std::vector<SvcBackend> out;
  if (backends.empty()) return out;
  out.reserve(slots);
  for (uint32_t s = 0; s < slots; ++s) {
    const SvcBackend* best = &backends[0];
    uint32_t best_score = SvcScore(s, *best);
    for (size_t i = 1; i < backends.size(); ++i) {
      const uint32_t sc = SvcScore(s, backends[i]);
      // Strictly greater: on a tie the smaller backend, first in
      // sorted order, keeps the slot.
      if (sc > best_score) {
        best = &backends[i];
        best_score = sc;
      }
    }
    out.push_back(*best);
  }
  return out;
}

auto SvcLbValue(const std::vector<SvcBackend>& table, uint32_t slots,
                uint32_t count) -> std::vector<uint8_t> {
  std::vector<uint8_t> out(8 + 8 * static_cast<size_t>(slots), 0);
  std::memcpy(out.data(), &count, sizeof(count));
  for (size_t i = 0; i < table.size() && i < slots; ++i) {
    const uint32_t ip = htonl(table[i].ip);
    const uint16_t port = htons(table[i].port);
    std::memcpy(out.data() + 8 + 8 * i, &ip, sizeof(ip));
    std::memcpy(out.data() + 8 + 8 * i + 4, &port, sizeof(port));
  }
  return out;
}

auto SvcBackendFromKey(const TableKey& key)
    -> std::pair<uint32_t, SvcBackend> {
  uint32_t number = 0;
  uint32_t ip = 0;
  uint16_t port = 0;
  if (key.size() >= 10) {
    std::memcpy(&number, key.data(), sizeof(number));
    std::memcpy(&ip, key.data() + 4, sizeof(ip));
    std::memcpy(&port, key.data() + 8, sizeof(port));
  }
  return {number, SvcBackend{ntohl(ip), ntohs(port)}};
}

auto MakeBpfSvcLbMap(int map_fd) -> std::unique_ptr<SvcLbMap> {
  return std::make_unique<BpfSvcLbMap>(map_fd);
}

auto SyncSvcLb(SvcLbMap& lb, uint32_t slots,
               const std::map<TableKey, uint32_t>& backends,
               const std::set<uint32_t>* numbers)
    -> std::expected<SvcLbReport, std::string> {
  std::map<uint32_t, std::vector<SvcBackend>> groups;
  for (const auto& [key, _] : backends) {
    auto [number, b] = SvcBackendFromKey(key);
    if (numbers != nullptr && !numbers->contains(number)) continue;
    groups[number].push_back(b);
  }
  std::set<uint32_t> gone;
  if (numbers != nullptr) {
    for (uint32_t n : *numbers) {
      if (!groups.contains(n)) gone.insert(n);
    }
  } else {
    auto have = lb.Numbers();
    if (!have) return std::unexpected(have.error());
    for (uint32_t n : *have) {
      if (!groups.contains(n)) gone.insert(n);
    }
  }
  SvcLbReport report;
  for (const auto& [number, bs] : groups) {
    const auto table = SvcPopulation(bs, slots);
    if (auto err = lb.Write(number, SvcLbValue(
            table, slots, static_cast<uint32_t>(bs.size())))) {
      return std::unexpected("service " + std::to_string(number) + ": " +
                             *err);
    }
    report.written++;
  }
  for (uint32_t number : gone) {
    if (auto err = lb.Erase(number)) {
      return std::unexpected("service " + std::to_string(number) + ": " +
                             *err);
    }
    report.erased++;
  }
  return report;
}

}  // namespace f
