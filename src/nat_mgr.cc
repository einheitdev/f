/// @file nat_mgr.cc
/// @brief NAT reply-mapping occupancy, reclamation and reporting.

#include "f/nat_mgr.h"

#include <cstring>
#include <utility>
#include <vector>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <spdlog/spdlog.h>
#include <unistd.h>

namespace f {

namespace {

/// Number of possible CPUs, for reading a per-CPU array. libbpf's
/// helper is the authority; a wrong value reads a short buffer and
/// under-counts silently, which is exactly the class of failure this
/// whole component exists to end.
auto NumPossibleCpus() -> int {
  static const int n = [] {
    int v = libbpf_num_possible_cpus();
    return v > 0 ? v : 1;
  }();
  return n;
}

/// Count a hash map's entries by walking its keys.
template <typename Key>
auto CountKeys(int fd) -> uint32_t {
  if (fd < 0) return 0;
  uint32_t n = 0;
  Key key{}, next{};
  while (bpf_map_get_next_key(fd, &key, &next) == 0) {
    n++;
    key = next;
  }
  return n;
}

/// One sweep of a reply-mapping map (`fwl_nat` or `fwl_nat6`): a
/// mapping goes when its anchor in `ct_fd` is gone AND it has been idle
/// for `grace_ns` (NatMgr's two conditions). `anchor` maps a mapping
/// key to its conntrack key. Returns {freed, live}.
template <typename Key, typename Value, typename CtKey, typename AnchorFn>
auto SweepMappings(int fd, int ct_fd, uint64_t now_ns, uint64_t grace_ns,
                   AnchorFn anchor) -> std::pair<uint32_t, uint32_t> {
  if (fd < 0) return {0, 0};
  Key key{}, next{};
  Value val{};
  std::vector<Key> dead;
  uint32_t live = 0;
  while (bpf_map_get_next_key(fd, &key, &next) == 0) {
    key = next;
    live++;
    if (bpf_map_lookup_elem(fd, &next, &val) != 0) continue;
    // Condition 1: the flow is over. Conntrack is the only authority
    // on that, and its own GC has already run this tick.
    if (ct_fd >= 0) {
      CtKey c = anchor(next);
      ConnValue cv{};
      if (bpf_map_lookup_elem(ct_fd, &c, &cv) == 0) {
        continue;  // still anchored: the flow is alive
      }
    }
    // Condition 2: and the mapping itself has gone quiet. This is what
    // makes "free when the flow ends" safe in the one case where the
    // anchor lies — a conntrack table at its own cap silently refuses
    // the insert, and the mapping would otherwise be reclaimed out
    // from under traffic that is still flowing.
    if (now_ns <= val.last_seen_ns ||
        now_ns - val.last_seen_ns < grace_ns) {
      continue;
    }
    dead.push_back(next);
  }
  uint32_t freed = 0;
  for (const auto& k : dead) {
    if (bpf_map_delete_elem(fd, &k) == 0) freed++;
  }
  return {freed, live};
}

}  // namespace

auto NatMgr::Anchor(const FwlNatKey& k) -> ConnKey {
  // The mapping key is the REPLY direction; the conntrack entry the
  // datapath inserts is the post-NAT FORWARD direction. One is the
  // other with both endpoints swapped — addresses and ports together.
  ConnKey c{};
  c.src_addr = k.dst_addr;
  c.dst_addr = k.src_addr;
  c.src_port = k.dst_port;
  c.dst_port = k.src_port;
  c.proto = k.proto;
  return c;
}

auto NatMgr::Anchor6(const FwlNat6Key& k) -> ConnKey6 {
  // As Anchor: the reply-direction key with both endpoints swapped.
  ConnKey6 c{};
  std::memcpy(c.src_addr, k.dst_addr, sizeof(c.src_addr));
  std::memcpy(c.dst_addr, k.src_addr, sizeof(c.dst_addr));
  c.src_port = k.dst_port;
  c.dst_port = k.src_port;
  c.proto = k.proto;
  return c;
}

auto NatMgr::Entries() const -> uint32_t {
  return CountKeys<FwlNatKey>(map_fd);
}

auto NatMgr::Entries6() const -> uint32_t {
  return CountKeys<FwlNat6Key>(map6_fd);
}

auto NatMgr::Stat(FwlNatStat slot) const -> uint64_t {
  if (stats_fd < 0) return 0;
  std::vector<uint64_t> per_cpu(
      static_cast<size_t>(NumPossibleCpus()), 0);
  uint32_t k = static_cast<uint32_t>(slot);
  if (bpf_map_lookup_elem(stats_fd, &k, per_cpu.data()) != 0) {
    return 0;
  }
  uint64_t total = 0;
  for (uint64_t v : per_cpu) total += v;
  return total;
}

auto NatMgr::GetState() const -> nlohmann::json {
  uint32_t entries = Entries();
  uint32_t pct = max_entries > 0
                     ? static_cast<uint32_t>(
                           (static_cast<uint64_t>(entries) * 100) /
                           max_entries)
                     : 0;
  uint64_t refused = Stat(kFwlNatStatRefused);
  nlohmann::json out = {
      {"enabled", enabled},
      {"entries", entries},
      {"max_entries", max_entries},
      {"occupancy_pct", pct},
      {"high_water", high_water > entries ? high_water : entries},
      {"grace_s", grace_s},
      {"total_reclaimed", total_reclaimed},
      // The datapath's own tally. `refused` is the one that means a
      // packet was dropped rather than misdelivered; `table_full` says
      // the refusal was the cap rather than a port collision the
      // fallback could not resolve.
      {"installed", Stat(kFwlNatStatInstalled)},
      {"port_reallocated", Stat(kFwlNatStatRealloc)},
      {"refused", refused},
      {"table_full", Stat(kFwlNatStatTableFull)},
      {"denat", Stat(kFwlNatStatDenat)},
      // A subset of `denat`: the return translations that were ICMP
      // errors read off their embedded datagram. Reported separately
      // because a masquerading network with this at zero and TCP
      // flowing is the path-MTU black hole, and nothing else in this
      // object would say so.
      {"icmp_error", Stat(kFwlNatStatIcmpErr)},
  };
  // The IPv6 mappings, only where a zone translates IPv6: an IPv4-only
  // node reports what it always did. The tally above counts both.
  if (map6_fd >= 0) {
    out["entries6"] = Entries6();
    out["max_entries6"] = max_entries6;
  }
  return out;
}

auto NatMgr::SetState(const nlohmann::json& j) -> bool {
  if (j.contains("grace_s")) {
    grace_s = j["grace_s"].get<uint32_t>();
  }
  if (j.contains("warn_pct")) {
    warn_pct = j["warn_pct"].get<uint32_t>();
  }
  return true;
}

auto NatMgr::RunGc(uint64_t now_ns) -> uint32_t {
  if ((map_fd < 0 && map6_fd < 0) || !enabled) return 0;
  uint64_t grace_ns =
      static_cast<uint64_t>(grace_s) * 1'000'000'000ULL;
  auto [freed, live] = SweepMappings<FwlNatKey, FwlNatValue, ConnKey>(
      map_fd, conntrack_fd, now_ns, grace_ns, &NatMgr::Anchor);
  // The IPv6 mappings, against their own anchors in conntrack6.
  auto [freed6, live6] = SweepMappings<FwlNat6Key, FwlNat6Value, ConnKey6>(
      map6_fd, conntrack6_fd, now_ns, grace_ns, &NatMgr::Anchor6);
  total_reclaimed += freed + freed6;
  if (live > high_water) high_water = live;
  return freed + freed6;
}

auto NatMgr::MaybeRunGc(uint64_t now_ns, uint32_t gc_interval_s)
    -> uint32_t {
  if (!enabled || gc_interval_s == 0) return 0;
  uint64_t interval_ns =
      static_cast<uint64_t>(gc_interval_s) * 1'000'000'000ULL;
  if (last_gc_ns != 0 && now_ns - last_gc_ns < interval_ns) {
    return 0;
  }
  last_gc_ns = now_ns;
  uint32_t freed = RunGc(now_ns);

  // --- the loud half ------------------------------------------------
  // Every one of this table's failures used to be silent, which is why
  // they survived a 48 h soak, a NAT soak and 1434 corpus cases. A
  // refusal means a packet was DROPPED to avoid misdelivering somebody
  // else's traffic; it is never routine and it is always logged.
  uint64_t refused = Stat(kFwlNatStatRefused);
  if (refused > reported_refusals) {
    uint64_t full = Stat(kFwlNatStatTableFull);
    spdlog::error(
        "NAT: refused {} mapping(s) since the last sweep — those "
        "packets were DROPPED. {} of {} total refusals were the "
        "{}-entry fwl_nat table being FULL; the rest were collisions "
        "no free port could resolve (49152-65535 at XDP, 61440-65535 "
        "for an endpoints zone's masquerade, each port per destination "
        "address and port), or a frame with no L4 port to move (ICMP). "
        "New connections through the NAT are failing.",
        refused - reported_refusals, full, refused, max_entries);
    reported_refusals = refused;
  }

  uint32_t entries = Entries();
  if (entries > high_water) high_water = entries;
  uint32_t pct = max_entries > 0
                     ? static_cast<uint32_t>(
                           (static_cast<uint64_t>(entries) * 100) /
                           max_entries)
                     : 0;
  if (pct >= warn_pct && pct > warned_at_pct) {
    spdlog::warn(
        "NAT: fwl_nat is {}% full ({} of {} mappings). Reclaimed {} "
        "this sweep, {} in total. At 100% new connections are refused "
        "and dropped, not queued.",
        pct, entries, max_entries, freed, total_reclaimed);
    warned_at_pct = pct;
  } else if (pct + 10 < warned_at_pct) {
    // Fell well back below the last warning: re-arm, so the next climb
    // is reported instead of being swallowed as "already warned".
    spdlog::info("NAT: fwl_nat back down to {}% ({} mappings).", pct,
                 entries);
    warned_at_pct = 0;
  }
  if (freed > 0) {
    spdlog::debug("NAT gc: reclaimed {} mapping(s), {} live.", freed,
                  entries);
  }
  return freed;
}

}  // namespace f
