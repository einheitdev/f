/// @file l7_local.cc
/// @brief The box's own addresses, for the Layer 7 park (f/l7_local.h).

#include "f/l7_local.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <sys/random.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <format>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <bpf/bpf.h>

namespace f {

namespace {

// The bytes of an address of each family.
constexpr size_t kV4Bytes = 4;
constexpr size_t kV6Bytes = 16;
constexpr int kV6 = 6;

}  // namespace

auto LocalAddressKey(const LocalAddress& a) -> std::vector<uint8_t> {
  const size_t n = a.family == 4 ? kV4Bytes : kV6Bytes;
  return {a.bytes.begin(), a.bytes.begin() + static_cast<ptrdiff_t>(n)};
}

auto LocalAddressText(const LocalAddress& a) -> std::string {
  std::array<char, INET6_ADDRSTRLEN> buf{};
  inet_ntop(a.family == 4 ? AF_INET : AF_INET6, a.bytes.data(), buf.data(),
            buf.size());
  return buf.data();
}

auto DiffLocalAddresses(const std::set<LocalAddress>& have,
                        const std::set<LocalAddress>& want)
    -> LocalAddressDelta {
  LocalAddressDelta d;
  std::ranges::set_difference(want, have, std::back_inserter(d.add));
  std::ranges::set_difference(have, want, std::back_inserter(d.remove));
  return d;
}

namespace {

auto ReadKernelAddresses(std::set<LocalAddress>* out) -> bool {
  struct ifaddrs* addrs = nullptr;
  if (getifaddrs(&addrs) != 0) return false;
  for (struct ifaddrs* a = addrs; a != nullptr; a = a->ifa_next) {
    if (a->ifa_addr == nullptr) continue;
    LocalAddress l;
    if (a->ifa_addr->sa_family == AF_INET) {
      l.family = 4;
      // The kernel's sockaddr of the family it names.
      // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
      const auto* in = reinterpret_cast<const sockaddr_in*>(a->ifa_addr);
      std::memcpy(l.bytes.data(), &in->sin_addr, kV4Bytes);
    } else if (a->ifa_addr->sa_family == AF_INET6) {
      l.family = kV6;
      // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
      const auto* in6 = reinterpret_cast<const sockaddr_in6*>(a->ifa_addr);
      std::memcpy(l.bytes.data(), &in6->sin6_addr, kV6Bytes);
    } else {
      continue;
    }
    out->insert(l);
  }
  freeifaddrs(addrs);
  return true;
}

auto ReadKernelMap(int fd, int family) -> std::set<LocalAddress> {
  std::set<LocalAddress> out;
  const size_t n = family == 4 ? kV4Bytes : kV6Bytes;
  std::array<uint8_t, kV6Bytes> key{};
  std::array<uint8_t, kV6Bytes> next{};
  void* prev = nullptr;
  while (bpf_map_get_next_key(fd, prev, next.data()) == 0) {
    LocalAddress a;
    a.family = family;
    std::copy_n(next.begin(), n, a.bytes.begin());
    out.insert(a);
    key = next;
    prev = key.data();
  }
  return out;
}

auto PutKernel(int fd, const LocalAddress& a) -> int {
  const auto key = LocalAddressKey(a);
  const uint8_t one = 1;
  return bpf_map_update_elem(fd, key.data(), &one, BPF_ANY) == 0 ? 0
                                                                  : -errno;
}

auto EraseKernel(int fd, const LocalAddress& a) -> int {
  const auto key = LocalAddressKey(a);
  if (bpf_map_delete_elem(fd, key.data()) == 0 || errno == ENOENT) return 0;
  return -errno;
}

}  // namespace

auto KernelLocalAddressOps() -> LocalAddressOps {
  return {.read_addresses = ReadKernelAddresses,
          .read_map = ReadKernelMap,
          .put = PutKernel,
          .erase = EraseKernel};
}

auto SyncLocalAddresses(int fd4, int fd6, std::set<LocalAddress>* written,
                        const LocalAddressOps& ops) -> LocalAddressSync {
  LocalAddressSync r;
  if (fd4 < 0 && fd6 < 0) {
    r.ok = true;
    return r;
  }
  std::set<LocalAddress> want;
  if (!ops.read_addresses(&want)) {
    r.error = "the kernel's address list could not be read";
    return r;
  }
  if (want == *written) {
    r.ok = true;
    return r;
  }
  // What the maps hold, not what the last sync wrote: a pinned map an
  // earlier fwd filled may hold an address the box has since lost.
  std::set<LocalAddress> have;
  if (fd4 >= 0) have.merge(ops.read_map(fd4, 4));
  if (fd6 >= 0) have.merge(ops.read_map(fd6, kV6));
  const auto delta = DiffLocalAddresses(have, want);
  // Additions first: a flow to an address the box has is never held
  // because the list was half written.
  for (const auto& a : delta.add) {
    const int fd = a.family == 4 ? fd4 : fd6;
    if (fd < 0) continue;
    if (int err = ops.put(fd, a); err != 0) {
      if (r.error.empty()) {
        r.error = std::format("writing {} failed: {}", LocalAddressText(a),
                              std::strerror(-err));
      }
      continue;
    }
    r.added.push_back(a);
  }
  for (const auto& a : delta.remove) {
    const int fd = a.family == 4 ? fd4 : fd6;
    if (int err = ops.erase(fd, a); err != 0) {
      if (r.error.empty()) {
        r.error = std::format("removing {} failed: {}", LocalAddressText(a),
                              std::strerror(-err));
      }
      continue;
    }
    r.removed.push_back(a);
  }
  r.changed = !r.added.empty() || !r.removed.empty();
  r.ok = r.error.empty();
  // Only a sync that wrote everything is remembered: one that failed is
  // tried again on the next pass.
  if (r.ok) *written = std::move(want);
  return r;
}

namespace {

auto ReadInjectMap(int fd) -> std::map<uint32_t, uint8_t> {
  std::map<uint32_t, uint8_t> out;
  uint32_t key = 0;
  uint32_t next = 0;
  void* prev = nullptr;
  while (bpf_map_get_next_key(fd, prev, &next) == 0) {
    uint8_t mode = 0;
    if (bpf_map_lookup_elem(fd, &next, &mode) == 0) out[next] = mode;
    key = next;
    prev = &key;
  }
  return out;
}

auto PutInject(int fd, uint32_t ifindex, uint8_t mode) -> int {
  return bpf_map_update_elem(fd, &ifindex, &mode, BPF_ANY) == 0 ? 0
                                                                 : -errno;
}

auto EraseInject(int fd, uint32_t ifindex) -> int {
  if (bpf_map_delete_elem(fd, &ifindex) == 0 || errno == ENOENT) return 0;
  return -errno;
}

auto ReadSeal(int fd, uint32_t slot) -> std::optional<Seal> {
  Seal seal{};
  if (bpf_map_lookup_elem(fd, &slot, seal.data()) != 0) return std::nullopt;
  return seal;
}

auto WriteSeal(int fd, uint32_t slot, const Seal& seal) -> int {
  return bpf_map_update_elem(fd, &slot, seal.data(), BPF_ANY) == 0 ? 0
                                                                   : -errno;
}

auto IsNoSeal(const Seal& seal) -> bool {
  return std::ranges::all_of(seal, [](uint8_t b) { return b == 0; });
}

// A new seal from `ops.random`; all zero is no seal and is drawn again.
auto DrawSeal(const InjectSealOps& ops) -> std::optional<Seal> {
  Seal seal{};
  do {
    if (!ops.random(&seal)) return std::nullopt;
  } while (IsNoSeal(seal));
  return seal;
}

auto RandomSeal(Seal* out) -> bool {
  size_t got = 0;
  while (got < out->size()) {
    const ssize_t n = getrandom(out->data() + got, out->size() - got, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    got += static_cast<size_t>(n);
  }
  return true;
}

}  // namespace

auto KernelInjectPortOps() -> InjectPortOps {
  return {.read_map = ReadInjectMap, .put = PutInject, .erase = EraseInject};
}

auto SyncInjectPorts(int fd, const std::map<uint32_t, uint8_t>& want,
                     const InjectPortOps& ops) -> std::string {
  if (fd < 0) return "";
  const auto have = ops.read_map(fd);
  std::string error;
  for (const auto& [idx, mode] : want) {
    if (auto it = have.find(idx); it != have.end() && it->second == mode) {
      continue;
    }
    if (int err = ops.put(fd, idx, mode); err != 0 && error.empty()) {
      error = std::format("writing port {} failed: {}", idx,
                          std::strerror(-err));
    }
  }
  for (const auto& [idx, mode] : have) {
    if (want.contains(idx)) continue;
    if (int err = ops.erase(fd, idx); err != 0 && error.empty()) {
      error = std::format("removing port {} failed: {}", idx,
                          std::strerror(-err));
    }
  }
  return error;
}

auto ForgetInjectPorts(int fd, const std::vector<int>& ifindexes,
                       const InjectPortOps& ops) -> std::string {
  if (fd < 0) return "";
  std::string error;
  for (int idx : ifindexes) {
    if (idx <= 0) continue;
    if (int err = ops.erase(fd, static_cast<uint32_t>(idx));
        err != 0 && error.empty()) {
      error = std::format("removing port {} failed: {}", idx,
                          std::strerror(-err));
    }
  }
  return error;
}

auto ForgetDeletedInjectPorts(int fd, const LinkDrain& drain,
                              const std::vector<int>& present,
                              const InjectPortOps& ops) -> std::string {
  if (fd < 0) return "";
  std::vector<int> gone;
  for (const auto& ev : drain.events) {
    if (ev.deleted) gone.push_back(ev.ifindex);
  }
  if (drain.overflowed && !present.empty()) {
    const std::set<int> there(present.begin(), present.end());
    for (const auto& [idx, mode] : ops.read_map(fd)) {
      if (!there.contains(static_cast<int>(idx))) {
        gone.push_back(static_cast<int>(idx));
      }
    }
  }
  return ForgetInjectPorts(fd, gone, ops);
}

auto KernelInjectSealOps() -> InjectSealOps {
  return {.read = ReadSeal, .write = WriteSeal, .random = RandomSeal};
}

auto EnsureInjectSeal(int fd, const InjectSealOps& ops) -> std::string {
  if (fd < 0) return "";
  const auto have = ops.read(fd, l7::kSealCurrent);
  if (!have) return "the map cannot be read";
  if (!IsNoSeal(*have)) return "";
  const auto seal = DrawSeal(ops);
  if (!seal) return "no random bytes";
  if (int err = ops.write(fd, l7::kSealCurrent, *seal); err != 0) {
    return std::format("writing it failed: {}", std::strerror(-err));
  }
  return "";
}

auto RotateInjectSeal(int fd, const InjectSealOps& ops) -> std::string {
  if (fd < 0) return "";
  const auto have = ops.read(fd, l7::kSealCurrent);
  if (!have) return "the map cannot be read";
  const auto seal = DrawSeal(ops);
  if (!seal) return "no random bytes";
  // The one in use first: from the moment the guard seals with the new
  // one, the zone's program takes either.
  if (!IsNoSeal(*have)) {
    if (int err = ops.write(fd, l7::kSealPrevious, *have); err != 0) {
      return std::format("keeping the previous one failed: {}",
                         std::strerror(-err));
    }
  }
  if (int err = ops.write(fd, l7::kSealCurrent, *seal); err != 0) {
    return std::format("writing the new one failed: {}",
                       std::strerror(-err));
  }
  return "";
}

auto ClearPreviousSeal(int fd, const InjectSealOps& ops) -> std::string {
  if (fd < 0) return "";
  if (int err = ops.write(fd, l7::kSealPrevious, Seal{}); err != 0) {
    return std::format("clearing the previous one failed: {}",
                       std::strerror(-err));
  }
  return "";
}

auto SealRotation::Tick(int fd, uint64_t now_ns, const InjectSealOps& ops)
    -> std::string {
  if (fd < 0) return "";
  if (keeping_ && drawn_ns_ && now_ns - *drawn_ns_ >= kGraceNs) {
    // Not tried again on failure: the next draw overwrites the slot.
    keeping_ = false;
    return ClearPreviousSeal(fd, ops);
  }
  if (drawn_ns_ && now_ns - *drawn_ns_ < kEveryNs) return "";
  drawn_ns_ = now_ns;
  auto err = RotateInjectSeal(fd, ops);
  // Whatever was written to the previous slot is cleared in time, even
  // when the new one was not written.
  keeping_ = true;
  return err;
}

}  // namespace f
