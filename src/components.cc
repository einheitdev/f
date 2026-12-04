/// @file components.cc
/// @brief Component GetState/SetState implementations.

#include "f/conntrack_mgr.h"
#include "f/iface_mgr.h"

#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <vector>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

namespace f {

// ============================================================
// IfaceMgr
// ============================================================

namespace {

/// True when the kernel currently has an XDP program on `ifindex`.
///
/// This used to be reported as the literal `true` for every tracked
/// interface, which made `fctl status` structurally incapable of
/// reporting a disarmed firewall: after an external detach (another
/// tool, `ip link set xdp off`, an interface replaced underneath us)
/// the daemon still claimed every interface was attached while
/// traffic passed unfiltered. Verified on hardware —
/// tests/system/hw/l8_03_attach_truth.sh saw 50/50 previously
/// dropped frames leak while status reported attached.
///
/// Asking the kernel costs one netlink round-trip per interface on a
/// status call, which is the right trade for a field whose entire
/// purpose is to answer "is the firewall actually on".
auto XdpAttached(int ifindex) -> bool {
  __u32 prog_id = 0;
  if (bpf_xdp_query_id(ifindex, 0, &prog_id) != 0) {
    return false;
  }
  return prog_id != 0;
}

}  // namespace

auto IfaceMgr::Record(const std::vector<int>& ifindexes) -> void {
  interfaces.clear();
  interfaces.reserve(ifindexes.size());
  for (int idx : ifindexes) {
    IfAttach entry{};
    entry.ifindex = idx;
    if (!if_indextoname(static_cast<unsigned int>(idx), entry.name)) {
      // Gone between attach and now; keep the slot so the count still
      // matches what the kernel accepted, and say what it was.
      std::snprintf(entry.name, sizeof(entry.name), "if%d", idx);
    }
    interfaces.push_back(entry);
  }
}

auto IfaceMgr::GetState() const -> nlohmann::json {
  auto arr = nlohmann::json::array();
  for (uint32_t i = 0; i < count(); i++) {
    arr.push_back({
        {"name", interfaces[i].name},
        {"ifindex", interfaces[i].ifindex},
        {"xdp_attached", XdpAttached(interfaces[i].ifindex)},
    });
  }
  return {{"interfaces", arr}, {"count", count()}};
}

auto IfaceMgr::SetState(const nlohmann::json& j)
    -> bool {
  (void)j;
  return false;
}

// ============================================================
// ConntrackMgr
// ============================================================

auto ConnStateLabel(uint8_t state) -> const char* {
  if ((state & kConnReset) != 0) return "reset";
  if ((state & kConnFinBoth) == kConnFinBoth) return "closed";
  if ((state & kConnFinBoth) != 0) return "half-closed";
  return "established";
}

namespace {

/// How many keys `fd` holds; 0 for no map.
template <typename Key>
auto CountEntries(int fd) -> uint32_t {
  uint32_t entries = 0;
  if (fd < 0) return 0;
  Key key{}, next{};
  while (bpf_map_get_next_key(fd, &key, &next) == 0) {
    entries++;
    key = next;
  }
  return entries;
}

/// One conntrack map's sweep: delete every entry idle past its limit
/// (`closed_ns` for a closed or reset connection, `timeout_ns`
/// otherwise). Adds the closed entries it saw to `closed_seen`.
template <typename Key>
auto SweepConntrackMap(int fd, uint64_t now_ns, uint64_t timeout_ns,
                       uint64_t closed_ns, uint32_t& closed_seen)
    -> uint32_t {
  if (fd < 0) return 0;
  Key key{}, next{};
  ConnValue val{};
  std::vector<Key> stale;
  while (bpf_map_get_next_key(fd, &key, &next) == 0) {
    if (bpf_map_lookup_elem(fd, &next, &val) == 0) {
      // A connection both ends have finished with is not idle
      // traffic waiting to resume; it is over. The datapath sets one
      // `state` bit per direction on a FIN, so both bits mean each
      // end said it was done and the entry can go in seconds rather
      // than occupy a slot for the full idle timeout. One of them is
      // a half-closed connection, which may stay quiet for as long as
      // an open one and keeps the idle timeout.
      //
      // Not deleted the moment the second FIN lands, on purpose: the
      // final ACK is still to come, and an entry deleted before it
      // arrives makes that ACK read INVALID -- a firewall dropping
      // the last packet of every clean close.
      const bool closed = ConnClosed(val.state);
      const uint64_t limit = closed ? closed_ns : timeout_ns;
      if (closed) closed_seen++;
      if (now_ns > val.last_seen_ns &&
          now_ns - val.last_seen_ns > limit) {
        stale.push_back(next);
      }
    }
    key = next;
  }
  uint32_t evicted = 0;
  for (const auto& k : stale) {
    if (bpf_map_delete_elem(fd, &k) == 0) {
      evicted++;
    }
  }
  return evicted;
}

}  // namespace

auto ConntrackMgr::GetState() const -> nlohmann::json {
  return {
      {"enabled", enabled},
      {"timeout_s", timeout_s},
      {"closed_timeout_s", closed_timeout_s},
      {"closed", last_closed},
      {"gc_interval_s", gc_interval_s},
      {"entries", CountEntries<ConnKey>(map_fd)},
      // The IPv6 flows, in `conntrack6`: 0 when no unit tracks IPv6.
      {"entries6", CountEntries<ConnKey6>(map6_fd)},
      {"total_evicted", total_evicted},
  };
}

auto ConntrackMgr::SetState(const nlohmann::json& j)
    -> bool {
  if (j.contains("enabled")) {
    enabled = j["enabled"].get<bool>();
  }
  if (j.contains("timeout_s")) {
    timeout_s = j["timeout_s"].get<uint32_t>();
  }
  if (j.contains("gc_interval_s")) {
    gc_interval_s = j["gc_interval_s"].get<uint32_t>();
  }
  return true;
}

auto ConntrackMgr::RunGc(uint64_t now_ns) -> uint32_t {
  if ((map_fd < 0 && map6_fd < 0) || !enabled || timeout_s == 0) {
    return 0;
  }
  const uint64_t timeout_ns =
      static_cast<uint64_t>(timeout_s) * 1'000'000'000ULL;
  const uint64_t closed_ns =
      static_cast<uint64_t>(closed_timeout_s) * 1'000'000'000ULL;
  uint32_t closed_seen = 0;
  uint32_t evicted = SweepConntrackMap<ConnKey>(
      map_fd, now_ns, timeout_ns, closed_ns, closed_seen);
  evicted += SweepConntrackMap<ConnKey6>(map6_fd, now_ns, timeout_ns,
                                         closed_ns, closed_seen);
  last_closed = closed_seen;
  total_evicted += evicted;
  return evicted;
}

auto ConntrackMgr::MaybeRunGc(uint64_t now_ns)
    -> uint32_t {
  if (!enabled || gc_interval_s == 0) {
    return 0;
  }
  uint64_t interval_ns =
      static_cast<uint64_t>(gc_interval_s) * 1'000'000'000ULL;
  if (last_gc_ns != 0 &&
      now_ns - last_gc_ns < interval_ns) {
    return 0;
  }
  last_gc_ns = now_ns;
  return RunGc(now_ns);
}

}  // namespace f
