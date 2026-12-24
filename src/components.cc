/// @file components.cc
/// @brief Component GetState/SetState implementations.

#include "f/conntrack_mgr.h"
#include "f/iface_mgr.h"

#include <arpa/inet.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <format>
#include <string>
#include <vector>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <spdlog/spdlog.h>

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

/// A map's `max_entries`, or 0 when it cannot be asked.
auto MapCapacity(int fd) -> uint32_t {
  if (fd < 0) return 0;
  struct bpf_map_info info = {};
  uint32_t len = sizeof(info);
  if (bpf_obj_get_info_by_fd(fd, &info, &len) != 0) return 0;
  return info.max_entries;
}

/// One conntrack map's sweep: delete every entry idle past the
/// timeout of its kind (`mgr.TimeoutFor`), scaled by `scale`
/// thousandths. Adds the closed entries it saw to `closed_seen`.
///
/// The walk collects the stale keys and the deletes come after it, so
/// each entry is read again just before it is deleted, and kept if it
/// is no longer stale. A walk of a full table takes long enough for a
/// client to use a stale entry's tuple again in between: a new
/// connection's SYN makes the old entry its own (the Layer 7 park
/// holds it there, PENDING), and deleting that by the walk's reading
/// lost the new connection's state. A held flow behind a `masquerade`
/// then had its next segment make a fresh anchor, with no L7 state,
/// which the park passed unread through 0.18.1. What is left is the
/// time between the second read and the delete, one system call: the
/// map has no compare-and-delete, and BPF_F_LOCK needs a spin lock in
/// the value, which `ConnValue` does not have. The park refuses what
/// that window can still lose (`fwl_l7_orphaned` in fwl/fwl/l7park.py).
template <typename Key>
auto SweepConntrackMap(
    int fd, uint64_t now_ns, const ConntrackMgr& mgr, uint32_t scale,
    uint32_t& closed_seen,
    std::array<uint32_t, kConnKinds.size()>& by_kind) -> uint32_t {
  if (fd < 0) return 0;
  Key key{}, next{};
  ConnValue val{};
  std::vector<Key> stale;
  // Milliseconds times a million: the scale is in thousandths.
  auto idle = [&](const Key& k, const ConnValue& v) {
    const uint64_t limit =
        static_cast<uint64_t>(mgr.TimeoutFor(k.proto, v.state)) * scale *
        1'000'000ULL;
    return now_ns > v.last_seen_ns && now_ns - v.last_seen_ns > limit;
  };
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
      if (ConnClosed(val.state)) closed_seen++;
      if (idle(next, val)) {
        stale.push_back(next);
      } else {
        ++by_kind[static_cast<size_t>(ConnKindOf(next.proto, val.state))];
      }
    }
    key = next;
  }
  if (mgr.before_delete) mgr.before_delete();
  uint32_t evicted = 0;
  for (const auto& k : stale) {
    if (bpf_map_lookup_elem(fd, &k, &val) != 0) continue;
    if (!idle(k, val)) {
      // Used again since the walk read it: kept, and counted as what
      // it is now.
      ++by_kind[static_cast<size_t>(ConnKindOf(k.proto, val.state))];
      continue;
    }
    if (bpf_map_delete_elem(fd, &k) == 0) {
      evicted++;
    }
  }
  return evicted;
}

}  // namespace

auto ConnKindName(ConnKind kind) -> const char* {
  switch (kind) {
    case ConnKind::kTcpEstablished: return "tcp_established";
    case ConnKind::kTcpOpening: return "tcp_opening";
    case ConnKind::kTcpClosing: return "tcp_closing";
    case ConnKind::kTcpClosed: return "tcp_closed";
    case ConnKind::kUdp: return "udp";
    case ConnKind::kUdpStream: return "udp_stream";
    case ConnKind::kIcmp: return "icmp";
    case ConnKind::kOther: return "other";
  }
  return "other";
}

auto ConnKindNamed(std::string_view name) -> std::optional<ConnKind> {
  std::string want(name);
  std::replace(want.begin(), want.end(), '-', '_');
  for (const auto kind : kConnKinds) {
    if (want == ConnKindName(kind)) return kind;
  }
  return std::nullopt;
}

auto ConnTimeouts::Of(ConnKind kind) const -> uint32_t {
  switch (kind) {
    case ConnKind::kTcpEstablished: return tcp_established;
    case ConnKind::kTcpOpening: return tcp_opening;
    case ConnKind::kTcpClosing: return tcp_closing;
    case ConnKind::kTcpClosed: return tcp_closed;
    case ConnKind::kUdp: return udp;
    case ConnKind::kUdpStream: return udp_stream;
    case ConnKind::kIcmp: return icmp;
    case ConnKind::kOther: return other;
  }
  return other;
}

auto ConnTimeouts::Set(ConnKind kind, uint32_t seconds) -> void {
  switch (kind) {
    case ConnKind::kTcpEstablished: tcp_established = seconds; break;
    case ConnKind::kTcpOpening: tcp_opening = seconds; break;
    case ConnKind::kTcpClosing: tcp_closing = seconds; break;
    case ConnKind::kTcpClosed: tcp_closed = seconds; break;
    case ConnKind::kUdp: udp = seconds; break;
    case ConnKind::kUdpStream: udp_stream = seconds; break;
    case ConnKind::kIcmp: icmp = seconds; break;
    case ConnKind::kOther: other = seconds; break;
  }
}

auto ConnTimeouts::Longest() const -> uint32_t {
  uint32_t longest = 0;
  for (const auto kind : kConnKinds) longest = std::max(longest, Of(kind));
  return longest;
}

auto ConntrackMgr::TimeoutFor(uint8_t proto, uint8_t state) const
    -> uint32_t {
  const auto kind = ConnKindOf(proto, state);
  const uint32_t s = timeouts.Of(kind);
  if (!marks && kind == ConnKind::kTcpEstablished) {
    return std::min(s, kConnLegacyTcpS);
  }
  return s;
}

auto ConntrackMgr::ByKindJson() const -> nlohmann::json {
  if (!swept) return nullptr;
  nlohmann::json out = nlohmann::json::object();
  for (size_t i = 0; i < kConnKinds.size(); ++i) {
    out[ConnKindName(kConnKinds[i])] = last_by_kind[i];
  }
  return out;
}

auto ConntrackMgr::GetState() const -> nlohmann::json {
  nlohmann::json by_kind = nlohmann::json::object();
  for (const auto kind : kConnKinds) {
    by_kind[ConnKindName(kind)] = timeouts.Of(kind);
  }
  return {
      {"enabled", enabled},
      // What an open TCP session gets: the question the one timeout
      // there used to be was asked for. `timeouts` has every kind.
      {"timeout_s", TimeoutFor(6, kConnTracked)},
      {"closed_timeout_s", timeouts.tcp_closed},
      {"timeouts", by_kind},
      {"marks", marks},
      {"capacity", capacity != 0 ? capacity : MapCapacity(map_fd)},
      {"capacity6", capacity6 != 0 ? capacity6 : MapCapacity(map6_fd)},
      {"pressure_scale", last_scale},
      {"closed", last_closed},
      {"gc_interval_s", gc_interval_s},
      {"entries", CountEntries<ConnKey>(map_fd)},
      // The IPv6 flows, in `conntrack6`: 0 when no unit tracks IPv6.
      {"entries6", CountEntries<ConnKey6>(map6_fd)},
      {"total_evicted", total_evicted},
      {"by_kind", ByKindJson()},
  };
}

auto ConntrackMgr::SetState(const nlohmann::json& j)
    -> bool {
  if (j.contains("enabled")) {
    enabled = j["enabled"].get<bool>();
  }
  if (j.contains("timeouts") && j["timeouts"].is_object()) {
    for (const auto& [name, value] : j["timeouts"].items()) {
      if (const auto kind = ConnKindNamed(name)) {
        timeouts.Set(*kind, value.get<uint32_t>());
      }
    }
  }
  if (j.contains("gc_interval_s")) {
    gc_interval_s = j["gc_interval_s"].get<uint32_t>();
  }
  return true;
}

auto ConntrackMgr::RunGc(uint64_t now_ns) -> uint32_t {
  if ((map_fd < 0 && map6_fd < 0) || !enabled) {
    return 0;
  }
  // Each map against its own capacity: the two fill separately.
  capacity = MapCapacity(map_fd);
  capacity6 = MapCapacity(map6_fd);
  const uint32_t scale4 =
      ConnPressureScale(CountEntries<ConnKey>(map_fd), capacity);
  const uint32_t scale6 =
      ConnPressureScale(CountEntries<ConnKey6>(map6_fd), capacity6);
  const uint32_t scale = std::min(scale4, scale6);
  if (scale < 1000 && last_scale == 1000) {
    spdlog::warn(
        "conntrack: the table is more than 60% full, so idle flows are "
        "being given up early: every idle timeout is at {}% of what is "
        "set until it is not. `einheit-f show conntrack` lists what "
        "holds it",
        scale / 10);
  } else if (scale == 1000 && last_scale < 1000) {
    spdlog::info("conntrack: the table is under 60% full again; idle "
                 "timeouts are as set");
  }
  last_scale = scale;
  uint32_t closed_seen = 0;
  std::array<uint32_t, kConnKinds.size()> by_kind{};
  uint32_t evicted = SweepConntrackMap<ConnKey>(
      map_fd, now_ns, *this, scale4, closed_seen, by_kind);
  evicted += SweepConntrackMap<ConnKey6>(map6_fd, now_ns, *this, scale6,
                                         closed_seen, by_kind);
  last_by_kind = by_kind;
  swept = true;
  last_closed = closed_seen;
  total_evicted += evicted;
  return evicted;
}

namespace {

/// Delete every key of `fd`; how many went.
template <typename Key>
auto FlushMap(int fd) -> uint32_t {
  if (fd < 0) return 0;
  std::vector<Key> keys;
  Key key{}, next{};
  while (bpf_map_get_next_key(fd, &key, &next) == 0) {
    keys.push_back(next);
    key = next;
  }
  uint32_t gone = 0;
  for (const auto& k : keys) {
    if (bpf_map_delete_elem(fd, &k) == 0) gone++;
  }
  return gone;
}

/// Delete `key` or, failing that, `reverse`; 1 when one went.
template <typename Key>
auto DeleteEither(int fd, const Key& key, const Key& reverse)
    -> uint32_t {
  if (fd < 0) return 0;
  if (bpf_map_delete_elem(fd, &key) == 0) return 1;
  return bpf_map_delete_elem(fd, &reverse) == 0 ? 1 : 0;
}

}  // namespace

auto ConntrackMgr::DeleteFlow(uint8_t proto, const std::string& src,
                              uint16_t src_port, const std::string& dst,
                              uint16_t dst_port)
    -> std::expected<uint32_t, std::string> {
  const bool src6 = src.find(':') != std::string::npos;
  const bool dst6 = dst.find(':') != std::string::npos;
  if (src6 != dst6) {
    return std::unexpected(std::format(
        "{} and {} are of different address families", src, dst));
  }
  if (!src6) {
    ConnKey k{}, r{};
    if (inet_pton(AF_INET, src.c_str(), &k.src_addr) != 1) {
      return std::unexpected(
          std::format("'{}' is not an address", src));
    }
    if (inet_pton(AF_INET, dst.c_str(), &k.dst_addr) != 1) {
      return std::unexpected(
          std::format("'{}' is not an address", dst));
    }
    k.src_port = src_port;
    k.dst_port = dst_port;
    k.proto = proto;
    r.src_addr = k.dst_addr;
    r.dst_addr = k.src_addr;
    r.src_port = dst_port;
    r.dst_port = src_port;
    r.proto = proto;
    return DeleteEither(map_fd, k, r);
  }
  ConnKey6 k{}, r{};
  if (inet_pton(AF_INET6, src.c_str(), k.src_addr) != 1) {
    return std::unexpected(std::format("'{}' is not an address", src));
  }
  if (inet_pton(AF_INET6, dst.c_str(), k.dst_addr) != 1) {
    return std::unexpected(std::format("'{}' is not an address", dst));
  }
  k.src_port = src_port;
  k.dst_port = dst_port;
  k.proto = proto;
  std::memcpy(r.src_addr, k.dst_addr, sizeof(r.src_addr));
  std::memcpy(r.dst_addr, k.src_addr, sizeof(r.dst_addr));
  r.src_port = dst_port;
  r.dst_port = src_port;
  r.proto = proto;
  return DeleteEither(map6_fd, k, r);
}

auto ConntrackMgr::Flush() -> uint32_t {
  return FlushMap<ConnKey>(map_fd) + FlushMap<ConnKey6>(map6_fd);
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
