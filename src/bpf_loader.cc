/// @file bpf_loader.cc
/// @brief BPF program loading, attaching, and map management.
///
/// Uses libbpf's generic object API so the build doesn't depend
/// on a generated skeleton header.  The skeleton path is preferred
/// when available, but this file compiles without bpftool.

#include "f/bpf_loader.h"
#include "f/tables.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>

#include <sys/utsname.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include "f/l7_abi.h"
#include "f/services.h"
#include "f/types.h"
#include "f/xdp_ownership.h"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_link.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

namespace f {

namespace {

auto FindMap(struct bpf_object* obj, const char* name)
    -> int {
  struct bpf_map* map = bpf_object__find_map_by_name(
      obj, name);
  return map ? bpf_map__fd(map) : -1;
}

// Attach an XDP program to `ifindex`, preferring native (driver) mode
// but falling back to generic (SKB) mode. Native is line-rate, but some
// NICs have no native XDP — notably the RTL8125 (`r8169`), which rejects
// a native attach outright — and there the program must run in generic
// mode to work at all. Returns 0 on success (sets *generic to whether
// the fallback was used), else the errno from the generic attempt.
// `extra` is OR-ed into both attempts; a cold attach to an empty
// interface passes XDP_FLAGS_UPDATE_IF_NOEXIST so that a program
// appearing between the check and the attach is refused, not replaced.
//
// `want_generic` skips the native attempt: the port's redirects would
// be dropped in native mode (f/xdp_modes.h).
auto AttachXdpFallback(int ifindex, int prog_fd, bool* generic,
                       __u32 extra = 0, bool want_generic = false)
    -> int {
  int err = want_generic
                ? -EOPNOTSUPP
                : bpf_xdp_attach(ifindex, prog_fd,
                                 XDP_FLAGS_DRV_MODE | extra, nullptr);
  if (!err) {
    if (generic) *generic = false;
    return 0;
  }
  int gerr = bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_SKB_MODE | extra,
                            nullptr);
  if (!gerr) {
    if (generic) *generic = true;
    return 0;
  }
  return gerr;
}

// Move the program on `ifindex` to generic mode, keeping it the same
// program. The kernel never holds a native and a generic program on
// one port, so the native one comes off first and the port is bare for
// the microseconds between; when the generic attach fails, the native
// one goes back. 0 or a negative errno.
auto DemoteToGeneric(int ifindex, int prog_fd) -> int {
  bpf_xdp_detach(ifindex, XDP_FLAGS_DRV_MODE, nullptr);
  int err = bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_SKB_MODE, nullptr);
  if (err) {
    bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_DRV_MODE, nullptr);
  }
  return err;
}

// The other way: the generic program on `ifindex` comes off and the
// same program goes on in native mode, or back on in generic when the
// driver refuses. 0 or a negative errno.
auto PromoteToNative(int ifindex, int prog_fd) -> int {
  bpf_xdp_detach(ifindex, XDP_FLAGS_SKB_MODE, nullptr);
  const int err =
      bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_DRV_MODE, nullptr);
  if (err != 0) {
    bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_SKB_MODE, nullptr);
  }
  return err;
}

}  // namespace

auto CurrentXdpModeFlag(int ifindex) -> uint32_t {
  LIBBPF_OPTS(bpf_xdp_query_opts, opts);
  if (bpf_xdp_query(ifindex, 0, &opts) != 0) return 0;
  switch (opts.attach_mode) {
    case XDP_ATTACHED_DRV:
      return XDP_FLAGS_DRV_MODE;
    case XDP_ATTACHED_SKB:
      return XDP_FLAGS_SKB_MODE;
    case XDP_ATTACHED_HW:
      return XDP_FLAGS_HW_MODE;
    default:
      return 0;
  }
}

auto EthtoolDriverName(int ifindex) -> std::string {
  std::array<char, IF_NAMESIZE> name{};
  if (if_indextoname(static_cast<unsigned>(ifindex), name.data()) ==
      nullptr) {
    return {};
  }
  int sock = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (sock < 0) return {};
  struct ethtool_drvinfo info = {};
  info.cmd = ETHTOOL_GDRVINFO;
  struct ifreq ifr = {};
  std::memcpy(ifr.ifr_name, name.data(), IF_NAMESIZE - 1);
  // The ioctl's argument is untyped by its definition.
  ifr.ifr_data = reinterpret_cast<char*>(&info);
  int rc = ::ioctl(sock, SIOCETHTOOL, &ifr);
  ::close(sock);
  return rc == 0 ? std::string(info.driver) : std::string{};
}

auto QueryXdpPortCaps(int ifindex, bool features_known) -> XdpPortCaps {
  XdpPortCaps caps;
  caps.ifindex = ifindex;
  std::array<char, IF_NAMESIZE> name{};
  if (if_indextoname(static_cast<unsigned>(ifindex), name.data()) !=
      nullptr) {
    caps.ifname = name.data();
  }
  caps.driver = EthtoolDriverName(ifindex);
  caps.runs_native = CurrentXdpModeFlag(ifindex) == XDP_FLAGS_DRV_MODE;
  if (features_known) {
    // libbpf asks the netdev genetlink family. A kernel without it
    // answers with no features, which is why `features_known` comes
    // from the kernel's version and not from this answer: a device
    // with no XDP features at all (the r8169) answers the same.
    LIBBPF_OPTS(bpf_xdp_query_opts, opts);
    if (bpf_xdp_query(ifindex, 0, &opts) == 0) {
      caps.features_known = true;
      caps.features = opts.feature_flags;
    }
  }
  return caps;
}

auto AttachedIfindexes(const ZoneBundleHandles& handles)
    -> std::vector<int> {
  std::vector<int> out;
  for (const auto& prog : handles.programs) {
    out.insert(out.end(), prog.ifindexes.begin(), prog.ifindexes.end());
  }
  return out;
}

auto IsFwlXdpProgramName(std::string_view name) -> bool {
  return name.starts_with("fwl_");
}

auto TcHookName(TcHook hook) -> std::string_view {
  return hook == TcHook::kIngress ? "tc_ingress" : "tc_egress";
}

auto L7ParkHook(const ZoneBundleHandles& bundle, std::string_view zone)
    -> TcHook {
  const auto& l7 = bundle.l7_manifest;
  if (!l7.is_object() || !l7.contains("zones") || !l7["zones"].is_object()) {
    return TcHook::kIngress;
  }
  auto it = l7["zones"].find(std::string(zone));
  if (it == l7["zones"].end() || !it->is_object()) {
    return TcHook::kIngress;
  }
  return it->value("hook", std::string{}) == TcHookName(TcHook::kEgress)
             ? TcHook::kEgress
             : TcHook::kIngress;
}

auto IsSockHook6(SockHook hook) -> bool {
  return hook == SockHook::kConnect6 || hook == SockHook::kSendmsg6 ||
         hook == SockHook::kRecvmsg6 || hook == SockHook::kGetpeername6;
}

auto SockHookName(SockHook hook) -> std::string_view {
  switch (hook) {
    case SockHook::kConnect4:
      return "connect4";
    case SockHook::kSendmsg4:
      return "sendmsg4";
    case SockHook::kRecvmsg4:
      return "recvmsg4";
    case SockHook::kGetpeername4:
      return "getpeername4";
    case SockHook::kConnect6:
      return "connect6";
    case SockHook::kSendmsg6:
      return "sendmsg6";
    case SockHook::kRecvmsg6:
      return "recvmsg6";
    case SockHook::kGetpeername6:
      return "getpeername6";
  }
  return "?";
}

auto EndpointProgramEntries(const nlohmann::json& manifest)
    -> nlohmann::json {
  using nlohmann::json;
  if (!manifest.contains("endpoints") ||
      !manifest["endpoints"].is_object()) {
    return json::array();
  }
  const auto& e = manifest["endpoints"];
  if (!e.contains("programs") || !e["programs"].is_array()) {
    return json::array();
  }
  return e["programs"];
}

auto AccelEntries(const nlohmann::json& manifest) -> nlohmann::json {
  using nlohmann::json;
  if (!manifest.contains("endpoints") ||
      !manifest["endpoints"].is_object()) {
    return json::array();
  }
  const auto& e = manifest["endpoints"];
  if (!e.contains("accelerate") || !e["accelerate"].is_array()) {
    return json::array();
  }
  return e["accelerate"];
}

auto QueryIncumbentXdp(int ifindex) -> IncumbentXdp {
  IncumbentXdp inc;
  __u32 id = 0;
  if (bpf_xdp_query_id(ifindex, 0, &id) != 0 || id == 0) return inc;
  inc.id = id;
  int fd = bpf_prog_get_fd_by_id(id);
  if (fd < 0) return inc;
  struct bpf_prog_info info = {};
  __u32 len = sizeof(info);
  if (bpf_prog_get_info_by_fd(fd, &info, &len) == 0) {
    inc.name = info.name;
  }
  close(fd);
  return inc;
}

auto AttachedXdpPin(std::string_view pin_root, int ifindex) -> std::string {
  return std::format("{}/attached/xdp-{}", pin_root, ifindex);
}

auto RecordAttachedXdp(std::string_view pin_root, int ifindex, int prog_fd)
    -> void {
  if (pin_root.empty() || prog_fd < 0) return;
  const auto path = AttachedXdpPin(pin_root, ifindex);
  std::error_code ec;
  std::filesystem::create_directories(
      std::filesystem::path(path).parent_path(), ec);
  ::unlink(path.c_str());
  if (bpf_obj_pin(prog_fd, path.c_str()) != 0) {
    spdlog::warn("could not pin the program attached to ifindex {} at {} "
                 "({}): an fd that dies will not be able to adopt it",
                 ifindex, path, std::strerror(errno));
  }
}

auto ForgetAttachedXdp(std::string_view pin_root, int ifindex) -> void {
  if (pin_root.empty()) return;
  ::unlink(AttachedXdpPin(pin_root, ifindex).c_str());
}

auto QueryIncumbentXdp(int ifindex, std::string_view pin_root)
    -> IncumbentXdp {
  IncumbentXdp inc = QueryIncumbentXdp(ifindex);
  if (inc.id == 0 || !inc.name.empty() || pin_root.empty()) return inc;
  // Not readable by id. Is it the one fd pinned when it attached it?
  // The pin is fd's own file, so opening it needs no capability beyond
  // the ones fd has; the id says whether the program on the port is
  // still that one.
  const auto path = AttachedXdpPin(pin_root, ifindex);
  int fd = bpf_obj_get(path.c_str());
  if (fd < 0) return inc;
  struct bpf_prog_info info = {};
  __u32 len = sizeof(info);
  if (bpf_prog_get_info_by_fd(fd, &info, &len) == 0 && info.id == inc.id) {
    inc.name = info.name;
    inc.pinned_by_fd = true;
  }
  close(fd);
  return inc;
}

auto DetachXdp(int ifindex)
    -> std::expected<void, Error<BpfError>> {
  int err = bpf_xdp_detach(ifindex, CurrentXdpModeFlag(ifindex), nullptr);
  if (err) {
    return MakeError(BpfError::kDetachFailed,
        std::format("bpf_xdp_detach ifindex={} failed: {}",
                    ifindex, std::strerror(-err)));
  }
  return {};
}

auto ReplaceXdp(int ifindex, int new_prog_fd, int old_prog_fd,
                uint32_t mode)
    -> std::expected<void, Error<BpfError>> {
  // Atomic swap: the kernel replaces old_prog_fd with new_prog_fd on
  // ifindex in one operation, failing (EEXIST) if the currently
  // attached program is not old_prog_fd. This is the zero-drop hot
  // reload primitive. old_prog_fd < 0 means "attach if nothing is
  // there yet" (no REPLACE constraint).
  LIBBPF_OPTS(bpf_xdp_attach_opts, opts);
  __u32 flags = mode;
  if (old_prog_fd >= 0) {
    opts.old_prog_fd = old_prog_fd;
    flags |= XDP_FLAGS_REPLACE;
  }
  int err = bpf_xdp_attach(ifindex, new_prog_fd, flags, &opts);
  if (err) {
    return MakeError(BpfError::kAttachFailed,
        std::format("replace xdp on ifindex={} failed: {}",
                    ifindex, std::strerror(-err)));
  }
  return {};
}

// --- v0.4 § 6.2 multi-zone bundle loading ---------------------------

namespace {

// Loaded zone objects are kept alive for the daemon's lifetime;
// closing one would detach its maps.

// v0.4 § 6.6: resolve the program to attach for one loaded zone object,
// wiring a split pipeline if present.
//
// A single-program zone exposes `fwl_prog`. A split zone instead holds
// N `fwl_stage_i` XDP programs chained through the `fwl_stages`
// prog_array; the daemon must populate that array (index i -> stage i's
// program fd) before attaching, then attach stage 0 as the pipeline
// entry. Returns the entry program, or nullptr if neither shape is
// found.
auto ResolveZoneEntryProgram(struct bpf_object* obj,
                             const std::string& zone,
                             const char* entry_name = "fwl_prog")
    -> struct bpf_program* {
  struct bpf_program* prog =
      bpf_object__find_program_by_name(obj, entry_name);
  if (prog) return prog;

  int arr_fd = FindMap(obj, "fwl_stages");
  if (arr_fd < 0) return nullptr;  // not a split object either

  struct bpf_program* entry = nullptr;
  int n_stages = 0;
  for (uint32_t i = 0;; ++i) {
    std::string name = "fwl_stage_" + std::to_string(i);
    struct bpf_program* stage =
        bpf_object__find_program_by_name(obj, name.c_str());
    if (!stage) break;
    int fd = bpf_program__fd(stage);
    if (i == 0) entry = stage;
    uint32_t key = i;
    uint32_t val = static_cast<uint32_t>(fd);
    if (bpf_map_update_elem(arr_fd, &key, &val, BPF_ANY) != 0) {
      spdlog::error("zone '{}' prog_array update stage {} failed", zone, i);
      return nullptr;
    }
    ++n_stages;
  }
  if (entry) {
    spdlog::info("zone '{}' split pipeline: {} stages wired", zone,
                 n_stages);
  }
  return entry;
}

// The refusal of a port that runs an XDP program fd cannot call its
// own, with the command that takes it off in the mode it runs in: plain
// `xdp off` reaches only the native slot of a NIC with native XDP, and
// returns success with a generic program still there.
auto ForeignXdpRefusal(const std::string& zone, int ifindex,
                       const IncumbentXdp& inc) -> std::string {
  char ifname[IF_NAMESIZE] = {};
  if_indextoname(static_cast<unsigned>(ifindex), ifname);
  return std::format(
      "zone '{}': interface {} (ifindex {}) already runs XDP program id "
      "{} '{}', which fd did not attach; refusing to replace it. Detach "
      "it first if it is meant to go: {}. A program f itself left behind "
      "is recorded again by fd.service before fd starts; docs/recovery.md "
      "says what to do when it is not",
      zone, ifname, ifindex, inc.id, inc.name.empty() ? "?" : inc.name,
      XdpOffCommand(ifname, CurrentXdpModeFlag(ifindex)));
}

// Somebody else's XDP program on a port this bundle would attach to,
// asked before anything is opened or loaded; the refusal, or nothing.
// The attach loop asks again (a program may appear in between), but a
// refusal there comes after every object was loaded, which the bundle
// guard counts against the bundle: two starts beside a program the
// bundle has nothing to do with quarantined a good policy, and the
// rollback that put the previous version back found it quarantined
// too. The ports a hot reload replaces run the running bundle's own.
auto RefuseForeignXdp(
    const std::vector<std::string>& zones,
    const std::map<std::string, std::vector<int>>& zone_ifindexes,
    const ZoneBundleHandles* replace, std::string_view pin_root)
    -> std::optional<std::string> {
  std::set<int> replacing;
  if (replace != nullptr) {
    for (const auto& prev : replace->programs) {
      replacing.insert(prev.ifindexes.begin(), prev.ifindexes.end());
    }
  }
  for (const auto& zone : zones) {
    auto it = zone_ifindexes.find(zone);
    if (it == zone_ifindexes.end()) continue;
    for (int ifindex : it->second) {
      if (replacing.contains(ifindex)) continue;
      const IncumbentXdp inc = QueryIncumbentXdp(ifindex, pin_root);
      if (inc.id != 0 && !IsFwlXdpProgramName(inc.name)) {
        return ForeignXdpRefusal(zone, ifindex, inc);
      }
    }
  }
  return std::nullopt;
}

// Resolve a zone's interface names to ifindexes. Absent interfaces
// (if_nametoindex == 0) are skipped with a warning rather than failing
// the load — a zone's NIC may appear after boot.
auto ResolveZoneIfindexes(const std::vector<std::string>& ifaces)
    -> std::vector<int> {
  std::vector<int> out;
  for (const auto& name : ifaces) {
    unsigned int idx = if_nametoindex(name.c_str());
    if (idx == 0) {
      spdlog::warn("zone interface '{}' not present yet; skipping", name);
      continue;
    }
    out.push_back(static_cast<int>(idx));
  }
  return out;
}

}  // namespace

auto FillDevmap(const std::vector<int>& ifindexes, const DevmapWrite& write)
    -> std::optional<DevmapWriteFailure> {
  for (uint32_t slot = 0; slot < ifindexes.size(); ++slot) {
    int rc = write(slot, static_cast<uint32_t>(ifindexes[slot]));
    if (rc != 0) {
      return DevmapWriteFailure{slot, ifindexes[slot], rc < 0 ? -rc : rc};
    }
  }
  return std::nullopt;
}

auto RefreshMasqueradeAddresses(ZoneBundleHandles* handles,
                                const MasqueradeOps& ops)
    -> std::vector<MasqueradeChange> {
  std::vector<MasqueradeChange> changes;
  if (handles == nullptr || handles->legacy_nat_cfg) return changes;
  for (auto& zp : handles->programs) {
    if (zp.nat_cfg_fd < 0 || zp.masq_interfaces.empty()) continue;
    const uint32_t addr = ops.first_ipv4
                              ? ops.first_ipv4(zp.masq_interfaces)
                              : FirstZoneIpv4(zp.masq_interfaces);
    if (addr == 0 || addr == zp.masq_addr) continue;
    bool written = false;
    if (ops.write) {
      written = ops.write(zp.nat_cfg_fd, addr);
    } else {
      uint32_t key = 0;
      FwlNatCfg cfg{addr};
      written = bpf_map_update_elem(zp.nat_cfg_fd, &key, &cfg,
                                    BPF_ANY) == 0;
    }
    // A write that failed is tried again on the next pass: the
    // remembered address stays the one the map really holds.
    if (!written) continue;
    changes.push_back({zp.zone, zp.masq_addr, addr});
    zp.masq_addr = addr;
  }
  return changes;
}

auto FirstZoneIpv4(const std::vector<std::string>& ifaces)
    -> uint32_t {
  struct ifaddrs* addrs = nullptr;
  if (getifaddrs(&addrs) != 0) {
    return 0;
  }
  uint32_t found = 0;
  for (const auto& want : ifaces) {
    for (struct ifaddrs* a = addrs; a != nullptr; a = a->ifa_next) {
      if (a->ifa_addr == nullptr ||
          a->ifa_addr->sa_family != AF_INET ||
          want != a->ifa_name) {
        continue;
      }
      found = reinterpret_cast<struct sockaddr_in*>(a->ifa_addr)
                  ->sin_addr.s_addr;
      break;
    }
    if (found != 0) {
      break;
    }
  }
  freeifaddrs(addrs);
  return found;
}

auto RejectOnVethNote(const std::string& zone, const ZoneRules& rules,
                      const std::vector<std::string>& veth_ports)
    -> std::string {
  if (veth_ports.empty()) return {};
  const bool rejects =
      rules.default_action.action == "reject" ||
      std::any_of(rules.rules.begin(), rules.rules.end(),
                  [](const LoadedRule& r) { return r.action == "reject"; });
  if (!rejects) return {};
  std::string ports;
  for (const auto& p : veth_ports) {
    if (!ports.empty()) ports += ", ";
    ports += p;
  }
  return std::format(
      "zone '{}' rejects, and {} is a veth: the kernel delivers a "
      "reject's answer (XDP_TX) across a veth pair only when the other "
      "end runs an XDP program of its own. Without one the packets are "
      "dropped as they should be and the answers never arrive, so the "
      "sender waits as it would for a drop. A physical port needs "
      "nothing.",
      zone, ports);
}

namespace {

/// Whether the interface's driver is veth (ETHTOOL_GDRVINFO).
auto IsVethPort(int ifindex) -> bool {
  std::array<char, IF_NAMESIZE> name{};
  if (if_indextoname(static_cast<unsigned>(ifindex), name.data()) ==
      nullptr) {
    return false;
  }
  int sock = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (sock < 0) return false;
  struct ethtool_drvinfo info = {};
  info.cmd = ETHTOOL_GDRVINFO;
  struct ifreq ifr = {};
  std::memcpy(ifr.ifr_name, name.data(), IF_NAMESIZE - 1);
  // The ioctl's argument is untyped by its definition.
  ifr.ifr_data = reinterpret_cast<char*>(&info);
  const int rc = ::ioctl(sock, SIOCETHTOOL, &ifr);
  ::close(sock);
  return rc == 0 && std::string_view(info.driver) == "veth";
}

/// Log `RejectOnVethNote` for a zone that was just attached.
auto WarnRejectOnVeth(const ZoneProgramHandle& zh) -> void {
  std::vector<std::string> veths;
  for (const int ifindex : zh.ifindexes) {
    std::array<char, IF_NAMESIZE> name{};
    if (IsVethPort(ifindex) &&
        if_indextoname(static_cast<unsigned>(ifindex), name.data())) {
      veths.emplace_back(name.data());
    }
  }
  if (const auto note = RejectOnVethNote(zh.zone, zh.rules, veths);
      !note.empty()) {
    spdlog::warn("{}", note);
  }
}

}  // namespace

auto ParseGeoipFile(std::string_view bundle_dir)
    -> std::expected<GeoipTries, Error<BpfError>> {
  using nlohmann::json;
  std::filesystem::path path =
      std::filesystem::path(bundle_dir) / "geoip.json";
  GeoipTries tries;
  std::ifstream gf(path);
  if (!gf) {
    // Absent file: the bundle has no geoip() calls.
    return tries;
  }
  std::stringstream ss;
  ss << gf.rdbuf();
  json doc;
  try {
    doc = json::parse(ss.str());
  } catch (const std::exception& e) {
    return MakeError(BpfError::kLoadFailed,
        std::format("parse geoip.json: {}", e.what()));
  }
  for (const auto& t : doc.value("tries", json::array())) {
    std::string map_name = t.at("map").get<std::string>();
    bool v6 = t.value("family", "ipv4") == "ipv6";
    std::vector<GeoipTrieEntry>& entries = tries[map_name];
    for (const auto& p : t.value("prefixes", json::array())) {
      std::string cidr = p.get<std::string>();
      auto slash = cidr.find('/');
      if (slash == std::string::npos) {
        return MakeError(BpfError::kLoadFailed,
            std::format("geoip.json prefix '{}' has no /len", cidr));
      }
      GeoipTrieEntry entry;
      entry.v6 = v6;
      entry.prefixlen = static_cast<uint32_t>(
          std::stoul(cidr.substr(slash + 1)));
      std::string addr = cidr.substr(0, slash);
      int rc = v6
          ? inet_pton(AF_INET6, addr.c_str(), entry.addr)
          : inet_pton(AF_INET, addr.c_str(), entry.addr);
      if (rc != 1) {
        return MakeError(BpfError::kLoadFailed,
            std::format("geoip.json address '{}' unparseable", addr));
      }
      uint32_t max_len = v6 ? 128 : 32;
      if (entry.prefixlen > max_len) {
        return MakeError(BpfError::kLoadFailed,
            std::format("geoip.json prefix '{}' length out of range",
                        cidr));
      }
      entries.push_back(entry);
    }
  }
  return tries;
}

// The kernel's LPM key for one entry: __u32 prefixlen (host order)
// followed by the address bytes. Written once, here, because the
// loader builds this key in three places (geoip populate, table sync,
// table diff read-back) and the runtime write path in a fourth, and
// four copies of a byte layout is how the layouts drift.
auto TrieKeyBytes(const GeoipTrieEntry& e) -> std::vector<uint8_t> {
  std::vector<uint8_t> key(e.v6 ? 20 : 8, 0);
  std::memcpy(key.data(), &e.prefixlen, sizeof(e.prefixlen));
  std::memcpy(key.data() + 4, e.addr, e.v6 ? 16 : 4);
  return key;
}

auto ParseTableSpecs(std::string_view bundle_dir)
    -> std::expected<std::vector<TableSpec>, Error<BpfError>> {
  using nlohmann::json;
  std::vector<TableSpec> specs;
  std::ifstream mf(std::filesystem::path(bundle_dir) / "manifest.json");
  if (!mf) {
    return specs;
  }
  std::stringstream ss;
  ss << mf.rdbuf();
  json manifest;
  try {
    manifest = json::parse(ss.str());
  } catch (const std::exception& e) {
    return MakeError(BpfError::kLoadFailed,
        std::format("parse manifest.json for tables: {}", e.what()));
  }
  if (!manifest.contains("tables")) {
    // No tables in this policy, or a bundle compiled before they
    // existed. Both are "nothing to fill".
    return specs;
  }
  if (!manifest["tables"].is_object()) {
    return MakeError(BpfError::kLoadFailed,
        "manifest.json 'tables' is not an object");
  }
  // cidr4/cidr6 are prefix tries fed from a file. ipv4/ipv6 are
  // exact hashes on an address, either fed or written by the
  // datapath (a ttl, lifetime "learned"). ident and port are exact
  // hashes on a u32 identity and a u16 port. They differ in map type,
  // key layout, in whether a feed exists, and in whether the contents
  // may be adopted across a reload, so the kind is not cosmetic.
  static const std::map<std::string, std::pair<TableKeyShape, bool>>
      kKinds = {
          {"cidr4", {TableKeyShape::kPrefix, false}},
          {"cidr6", {TableKeyShape::kPrefix, true}},
          {"ipv4", {TableKeyShape::kAddress, false}},
          {"ipv6", {TableKeyShape::kAddress, true}},
          {"ident", {TableKeyShape::kIdent, false}},
          {"port", {TableKeyShape::kPort, false}},
          {"service", {TableKeyShape::kService, false}},
          {"backend", {TableKeyShape::kBackend, false}},
          {"service6", {TableKeyShape::kService, true}},
          {"backend6", {TableKeyShape::kBackend, true}},
          {"origin", {TableKeyShape::kOrigin, false}},
          {"origin6", {TableKeyShape::kOrigin, true}},
          {"affinity", {TableKeyShape::kAffinity, false}},
          {"policy", {TableKeyShape::kPolicy, false}},
          {"fqdn", {TableKeyShape::kFqdn, false}},
          {"dns", {TableKeyShape::kDns, false}},
          {"cgroup", {TableKeyShape::kCgroup, false}},
      };
  for (const auto& [name, row] : manifest["tables"].items()) {
    if (!row.is_object()) {
      return MakeError(BpfError::kLoadFailed,
          std::format("manifest table '{}' is not an object", name));
    }
    TableSpec spec;
    spec.name = name;
    spec.referenced = row.value("referenced", true);
    if (!spec.referenced) {
      // No rule of an object reads it, so no object declares its map.
      // Recorded so `show` can say the table is declared and unused,
      // and never looked for in bpffs. Its kind, capacity and file are
      // kept where the manifest gives them: f-l7 may read it (`tls.sni
      // in <t>`), and then it takes runtime writes through its file
      // (AdoptL7Tables).
      spec.id = row.value("id", 0u);
      if (auto k = kKinds.find(row.value("kind", std::string("cidr4")));
          k != kKinds.end()) {
        spec.shape = k->second.first;
        spec.v6 = k->second.second;
      }
      spec.learned = row.value("lifetime", std::string()) == "learned";
      spec.valued = row.contains("value") && row["value"].is_string() &&
                    row["value"].get<std::string>() == "ident";
      spec.max_entries = row.value("max", 0u);
      if (row.contains("source") && row["source"].is_string()) {
        spec.source = row["source"].get<std::string>();
      }
      spec.writable = row.contains("writable") &&
                      row["writable"].is_boolean() &&
                      row["writable"].get<bool>() && !spec.source.empty();
      specs.push_back(spec);
      continue;
    }
    if (!row.contains("map") || !row["map"].is_string()) {
      return MakeError(BpfError::kLoadFailed,
          std::format("manifest table '{}' has no map name", name));
    }
    spec.map_name = row["map"].get<std::string>();
    spec.id = row.value("id", 0u);
    std::string kind = row.value("kind", std::string("cidr4"));
    auto known = kKinds.find(kind);
    if (known == kKinds.end()) {
      return MakeError(BpfError::kLoadFailed,
          std::format("manifest table '{}' has unknown kind '{}'",
                      name, kind));
    }
    spec.shape = known->second.first;
    spec.v6 = known->second.second;
    // Which tables the datapath writes is the manifest's to say, in
    // `lifetime`; a bundle from before fed exact tables existed said it
    // only through the kind, and every exact table then was learned.
    if (row.contains("lifetime") && row["lifetime"].is_string()) {
      spec.learned = row["lifetime"].get<std::string>() == "learned";
    } else {
      spec.learned = spec.shape == TableKeyShape::kAddress;
    }
    if (spec.learned && spec.shape != TableKeyShape::kAddress &&
        spec.shape != TableKeyShape::kDns) {
      return MakeError(BpfError::kLoadFailed,
          std::format("manifest table '{}' is kind = {} and written by "
                      "rules; only an address can be remembered",
                      name, kind));
    }
    if (spec.shape == TableKeyShape::kDns && !spec.learned) {
      // What DNS told the endpoints has no file; a fed one would be a
      // compiler this daemon does not understand.
      return MakeError(BpfError::kLoadFailed,
          std::format("manifest table '{}' is kind = dns and not learned",
                      name));
    }
    if (spec.shape == TableKeyShape::kDns) {
      // Keyed by the endpoint (absent: a bundle from before an @xdp
      // block could observe) or by the client's address. Another word
      // is a layout this daemon cannot read.
      const auto key = row.value("key", std::string("endpoint"));
      if (key != "endpoint" && key != "client") {
        return MakeError(BpfError::kLoadFailed,
            std::format("manifest table '{}' is kind = dns keyed by "
                        "'{}'; this fd knows endpoint and client",
                        name, key));
      }
      spec.dns_client = key == "client";
    }
    if (spec.shape == TableKeyShape::kService) {
      // A Service frontend: valued with its service number, and the
      // backend table and selection map fd derives (f/services.h).
      if (!row.contains("value") || !row["value"].is_string() ||
          row["value"].get<std::string>() != "service" ||
          !row.contains("backends") || !row["backends"].is_string() ||
          !row.contains("slots") || !row["slots"].is_number_unsigned() ||
          row["slots"].get<uint32_t>() == 0 || !row.contains("lb_map") ||
          !row["lb_map"].is_string()) {
        return MakeError(BpfError::kLoadFailed,
            std::format("manifest table '{}' is kind = {} and does "
                        "not name its value, backends, slots and "
                        "lb_map",
                        name, kind));
      }
      spec.valued = true;
      spec.backends = row["backends"].get<std::string>();
      spec.slots = row["slots"].get<uint32_t>();
      spec.lb_map = row["lb_map"].get<std::string>();
    } else if (spec.shape == TableKeyShape::kOrigin) {
      // A frontend's origins: valued with the service number a source
      // reaches (docs/FWL_V04_SPEC.md § Services, "Origins").
      if (!row.contains("value") || !row["value"].is_string() ||
          row["value"].get<std::string>() != "number") {
        return MakeError(BpfError::kLoadFailed,
            std::format("manifest table '{}' is kind = {} and does "
                        "not name its value (number)",
                        name, kind));
      }
      spec.valued = true;
    } else if (spec.shape == TableKeyShape::kAffinity) {
      // A frontend's affinity timeout: valued with seconds
      // (docs/FWL_V04_SPEC.md § Services, "Affinity timeouts").
      if (!row.contains("value") || !row["value"].is_string() ||
          row["value"].get<std::string>() != "seconds") {
        return MakeError(BpfError::kLoadFailed,
            std::format("manifest table '{}' is kind = {} and does "
                        "not name its value (seconds)",
                        name, kind));
      }
      spec.valued = true;
    } else if (spec.shape == TableKeyShape::kPolicy) {
      // NetworkPolicy admission is a set: the program reads presence,
      // and a value written here would be a layout it never reads.
      if (row.contains("value") && !row["value"].is_null()) {
        return MakeError(
            BpfError::kLoadFailed,
            std::format("manifest table '{}' is kind = {} with value "
                        "{}; a policy table is a set and has none",
                        name, kind, row["value"].dump()));
      }
    } else if (row.contains("value") && !row["value"].is_null()) {
      // The one value type. Anything else is a compiler newer than
      // this daemon, and guessing at a value layout would write
      // identities the program reads as something else.
      const bool ident = row["value"].is_string() &&
                         row["value"].get<std::string>() == "ident";
      const bool addr = row["value"].is_string() &&
                        row["value"].get<std::string>() == "ipv4";
      if (!ident && !addr) {
        return MakeError(BpfError::kLoadFailed,
            std::format("manifest table '{}' has value '{}'; this fd "
                        "knows value = ident and value = ipv4",
                        name, row["value"].dump()));
      }
      // An address value is an IPv4 tunnel endpoint on either key
      // family: `tunnel` keys it by IPv4, `tunnel6` by IPv6.
      spec.addr_value = addr;
      const bool named = spec.shape == TableKeyShape::kFqdn ||
                         spec.shape == TableKeyShape::kDns;
      if (named && addr) {
        return MakeError(BpfError::kLoadFailed,
            std::format("manifest table '{}' is kind = {} with value "
                        "ipv4; its value is a name class",
                        name, kind));
      }
      if (spec.shape != TableKeyShape::kPrefix &&
          spec.shape != TableKeyShape::kAddress && !named) {
        return MakeError(BpfError::kLoadFailed,
            std::format("manifest table '{}' is kind = {} with a value; "
                        "only an address-keyed table carries one",
                        name, kind));
      }
      spec.valued = true;
    }
    if (!row.contains("max") || !row["max"].is_number_unsigned()) {
      // Capacity is what makes "refuse rather than truncate"
      // enforceable. Guessing one would silently reinstate the
      // behaviour the rule exists to prevent.
      return MakeError(BpfError::kLoadFailed,
          std::format("manifest table '{}' has no max (capacity)",
                      name));
    }
    spec.max_entries = row["max"].get<uint32_t>();
    if (spec.learned) {
      // No feed to name, and a ttl instead. The ttl is enforced by the
      // datapath on read; the daemon carries it so `show` can say how
      // long an entry lives without re-reading the policy, and so a
      // reload can refuse to adopt a map whose ttl changed -- entries
      // inserted under a 60s rule mean something different under 7d.
      if (!row.contains("ttl") || !row["ttl"].is_number_unsigned() ||
          row["ttl"].get<uint32_t>() == 0) {
        return MakeError(BpfError::kLoadFailed,
            std::format("manifest table '{}' is written by rules but "
                        "declares no ttl; entries would never expire "
                        "and the map would fill with history nobody "
                        "asked to keep", name));
      }
      spec.ttl_s = row["ttl"].get<uint32_t>();
      specs.push_back(spec);
      continue;
    }
    if (!row.contains("source") || !row["source"].is_string() ||
        row["source"].get<std::string>().empty()) {
      return MakeError(BpfError::kLoadFailed,
          std::format("manifest table '{}' names no source file",
                      name));
    }
    spec.source = row["source"].get<std::string>();
    // Absent on a bundle compiled before runtime writes existed, and
    // absent means no: a table nobody declared writable is not one.
    spec.writable = row.contains("writable") &&
                    row["writable"].is_boolean() &&
                    row["writable"].get<bool>();
    specs.push_back(spec);
  }
  return specs;
}

auto ReadTableRows(const TableSpec& spec)
    -> std::expected<std::vector<TableRow>, Error<BpfError>> {
  std::error_code ec;
  if (spec.writable && !std::filesystem::exists(spec.source, ec) &&
      !ec) {
    // A writable table's file is the daemon's own, written on the
    // first runtime write. Not existing yet is a table nobody has
    // written to, which is empty and is not a broken feeder.
    return std::vector<TableRow>{};
  }
  if (!std::filesystem::is_regular_file(spec.source, ec) || ec) {
    return MakeError(BpfError::kFeedUnavailable,
        std::format("table '{}': source '{}' is not a readable file. "
                    "The table would load empty and every rule "
                    "matching against it would stop matching",
                    spec.name, spec.source));
  }
  std::ifstream ff(spec.source);
  if (!ff) {
    return MakeError(BpfError::kFeedUnavailable,
        std::format("table '{}': cannot open source '{}'",
                    spec.name, spec.source));
  }
  // Keyed by the canonical kernel key bytes so a key repeated in the
  // file counts once -- it is one entry in the map, and counting it
  // twice would refuse a feed the map would have held. The line it
  // was first seen on is kept so a conflicting repeat can name both.
  std::map<std::vector<uint8_t>, std::pair<uint32_t, uint32_t>> unique;
  std::string line;
  uint32_t lineno = 0;
  while (std::getline(ff, line)) {
    lineno++;
    auto hash = line.find('#');
    if (hash != std::string::npos) {
      line.erase(hash);
    }
    auto begin = line.find_first_not_of(" \t\r");
    if (begin == std::string::npos) {
      continue;
    }
    auto end = line.find_last_not_of(" \t\r");
    std::string item = line.substr(begin, end - begin + 1);
    if (spec.shape == TableKeyShape::kPrefix) {
      // A feed spells its prefixes out. The verbs take a bare address
      // as a host, but a file line with no length is more often a
      // feed in the wrong format than a list of hosts.
      const auto key_end = item.find_first_of(" \t=");
      if (item.substr(0, key_end).find('/') == std::string::npos) {
        return MakeError(BpfError::kFeedUnavailable,
            std::format("table '{}': {}:{}: '{}' has no /prefixlen",
                        spec.name, spec.source, lineno, item));
      }
    }
    auto row = ParseTableRow(item, spec);
    if (!row) {
      return MakeError(BpfError::kFeedUnavailable,
          std::format("table '{}': {}:{}: {}", spec.name, spec.source,
                      lineno, row.error()));
    }
    // Host bits cleared: the trie treats 10.0.0.5/24 and 10.0.0.0/24
    // as one node, so the diff has to as well, or a reconcile could
    // "remove" the stale spelling and take the live entry with it.
    auto [it, fresh] =
        unique.emplace(row->key, std::make_pair(row->value, lineno));
    if (!fresh && it->second.first != row->value) {
      return MakeError(BpfError::kFeedUnavailable,
          std::format("table '{}': {}:{}: {} is given identity {} here "
                      "and {} on line {}. Which one an address belongs "
                      "to is not the loader's to pick",
                      spec.name, spec.source, lineno,
                      FormatTableKey(spec, row->key), row->value,
                      it->second.first, it->second.second));
    }
  }
  if (unique.empty() && !spec.writable) {
    return MakeError(BpfError::kFeedUnavailable,
        std::format("table '{}': source '{}' holds no prefixes. An "
                    "empty table never matches, so this reads as a "
                    "broken feeder rather than as an empty threat "
                    "list", spec.name, spec.source));
  }
  if (unique.size() > spec.max_entries) {
    return MakeError(BpfError::kFeedUnavailable,
        std::format("table '{}': source '{}' holds {} distinct "
                    "prefixes but the table was created with room for "
                    "{}. Refused rather than truncated: {} entries "
                    "would be missing and a blocklist short of its "
                    "entries fails open",
                    spec.name, spec.source, unique.size(),
                    spec.max_entries,
                    unique.size() - spec.max_entries));
  }
  std::vector<TableRow> out;
  out.reserve(unique.size());
  for (const auto& [key, v] : unique) {
    out.push_back({key, v.first});
  }
  return out;
}

auto ReadTableFeed(const TableSpec& spec)
    -> std::expected<std::vector<GeoipTrieEntry>, Error<BpfError>> {
  auto rows = ReadTableRows(spec);
  if (!rows) return std::unexpected(rows.error());
  std::vector<GeoipTrieEntry> out;
  out.reserve(rows->size());
  for (const auto& r : *rows) {
    GeoipTrieEntry e;
    e.v6 = spec.v6;
    std::memcpy(&e.prefixlen, r.key.data(), sizeof(e.prefixlen));
    std::memcpy(e.addr, r.key.data() + 4, spec.v6 ? 16 : 4);
    out.push_back(e);
  }
  return out;
}

auto SyncTableMap(int map_fd, const TableSpec& spec,
                  const std::vector<TableRow>& want)
    -> std::expected<TableSyncReport, Error<BpfError>> {
  TableSyncReport report;
  const size_t key_size = TableKeySize(spec);
  // A set's value is a presence byte; a value table's a u32 identity.
  const size_t value_size = spec.valued ? sizeof(uint32_t) : 1;

  std::map<std::vector<uint8_t>, uint32_t> wanted;
  for (const auto& r : want) {
    wanted[CanonicalTableKey(spec, r.key)] = spec.valued ? r.value : 0;
  }

  // What the map holds now. On a fresh map this is empty and the diff
  // degenerates to "insert everything", which is the cold-boot path.
  // Keyed by the canonical (host bits cleared) spelling, holding the
  // bytes the map actually has and the value under them: a key written
  // by an older loader with host bits set is the same trie node as its
  // canonical form, and deleting it as "not wanted" would delete that
  // node.
  struct Present {
    std::vector<uint8_t> raw;
    uint32_t value = 0;
  };
  std::map<std::vector<uint8_t>, Present> present;
  std::vector<uint8_t> key(key_size, 0);
  std::vector<uint8_t> next(key_size, 0);
  std::vector<uint8_t> value(value_size, 0);
  bool have_key = false;
  while (bpf_map_get_next_key(map_fd, have_key ? key.data() : nullptr,
                              next.data()) == 0) {
    Present p{next, 0};
    if (spec.valued &&
        bpf_map_lookup_elem(map_fd, next.data(), value.data()) == 0) {
      std::memcpy(&p.value, value.data(), sizeof(p.value));
    }
    present[CanonicalTableKey(spec, next)] = std::move(p);
    key = next;
    have_key = true;
  }

  // Adds and in-place updates first, then deletes. At no instant is the
  // table missing an entry that both the old contents and the new
  // contents hold, so a packet arriving mid-sync is matched against a
  // SUPERSET of the two rather than against a gap. Clear-and-refill
  // would instead pass through empty, and an empty blocklist forwards
  // everything. A changed identity is one BPF_ANY update on the key
  // where it stands: a delete-then-add would let the address read as
  // world between the two.
  for (const auto& [k, v] : wanted) {
    auto it = present.find(k);
    if (it != present.end() && it->second.value == v) {
      report.unchanged++;
      continue;
    }
    std::vector<uint8_t> val(value_size, 0);
    if (spec.valued) {
      std::memcpy(val.data(), &v, sizeof(v));
    } else {
      val[0] = 1;
    }
    const auto& target = it != present.end() ? it->second.raw : k;
    if (bpf_map_update_elem(map_fd, target.data(), val.data(), BPF_ANY) !=
        0) {
      int err = errno;
      return MakeError(BpfError::kMapUpdateFailed,
          std::format("table insert failed after {} entries: {}",
                      report.added + report.updated, std::strerror(err)));
    }
    if (it != present.end()) {
      report.updated++;
    } else {
      report.added++;
    }
  }
  for (const auto& [canonical, p] : present) {
    if (wanted.contains(canonical)) {
      continue;
    }
    if (bpf_map_delete_elem(map_fd, p.raw.data()) == 0) {
      report.removed++;
    }
  }
  return report;
}

auto SyncTableTrie(int map_fd, bool v6,
                   const std::vector<GeoipTrieEntry>& want)
    -> std::expected<TableSyncReport, Error<BpfError>> {
  TableSpec spec;
  spec.v6 = v6;
  std::vector<TableRow> rows;
  rows.reserve(want.size());
  for (const auto& e : want) rows.push_back({TrieKeyBytes(e), 0});
  return SyncTableMap(map_fd, spec, rows);
}

namespace {

/// Insert one trie's entries into a loaded zone object's map. Pinned
/// by-name maps are shared across zone objects, so `done` dedupes.
auto PopulateGeoipTrie(struct bpf_object* obj,
                       const std::string& map_name,
                       const std::vector<GeoipTrieEntry>& entries,
                       std::set<std::string>& done) -> void {
  if (done.contains(map_name)) {
    return;
  }
  int map_fd = FindMap(obj, map_name.c_str());
  if (map_fd < 0) {
    return;
  }
  done.insert(map_name);
  uint8_t one = 1;
  size_t written = 0;
  for (const auto& e : entries) {
    // Kernel LPM key: __u32 prefixlen (host order) + address bytes.
    uint8_t key[20] = {};
    std::memcpy(key, &e.prefixlen, sizeof(e.prefixlen));
    std::memcpy(key + 4, e.addr, e.v6 ? 16 : 4);
    if (bpf_map_update_elem(map_fd, key, &one, BPF_ANY) == 0) {
      written++;
    }
  }
  spdlog::info("geoip trie '{}': {} of {} prefixes loaded", map_name,
               written, entries.size());
}

/// The shape a zone object declares for `map`, before it is loaded.
auto DeclaredShape(const struct bpf_map* map) -> PinnedMapShape {
  PinnedMapShape shape;
  shape.type = static_cast<uint32_t>(bpf_map__type(map));
  shape.key_size = bpf_map__key_size(map);
  shape.value_size = bpf_map__value_size(map);
  shape.max_entries = bpf_map__max_entries(map);
  shape.map_flags = bpf_map__map_flags(map);
  return shape;
}

/// The shape of the map already pinned at `path`, if one is there.
auto PinnedShape(const std::string& path)
    -> std::optional<PinnedMapShape> {
  int fd = bpf_obj_get(path.c_str());
  if (fd < 0) {
    return std::nullopt;
  }
  struct bpf_map_info info = {};
  uint32_t len = sizeof(info);
  int rc = bpf_map_get_info_by_fd(fd, &info, &len);
  ::close(fd);
  if (rc != 0) {
    return std::nullopt;
  }
  PinnedMapShape shape;
  shape.type = info.type;
  shape.key_size = info.key_size;
  shape.value_size = info.value_size;
  shape.max_entries = info.max_entries;
  shape.map_flags = info.map_flags;
  return shape;
}

/// Note which zone pinned each map name, so a later conflict can name
/// the zone the operator has to compare against rather than a path.
auto RecordPinnedMaps(struct bpf_object* obj,
                      const std::string& pin_root,
                      const std::string& zone,
                      std::map<std::string, std::string>& pinned_by)
    -> void {
  struct bpf_map* map = nullptr;
  bpf_object__for_each_map(map, obj) {
    const char* name = bpf_map__name(map);
    if (name == nullptr) {
      continue;
    }
    std::error_code ec;
    if (!std::filesystem::exists(pin_root + "/" + name, ec) || ec) {
      continue;
    }
    pinned_by.emplace(name, zone);
  }
}

/// Turn a failed zone-object load into a sentence naming the map and
/// the conflicting zones.
///
/// libbpf validates a map's definition against the pin it is reusing
/// and returns -EINVAL when they differ. That error names nothing, so
/// what reaches the operator is "load b.bpf.o failed: Invalid
/// argument" for a fault that is entirely specific: one map, two
/// zones, one number. Returns the empty string when no pinned map
/// disagrees — the failure was something else and the caller keeps
/// its own message.
auto ExplainPinConflict(
    struct bpf_object* obj, const std::string& pin_root,
    const std::string& zone,
    const std::map<std::string, std::string>& pinned_by) -> std::string {
  struct bpf_map* map = nullptr;
  bpf_object__for_each_map(map, obj) {
    const char* name = bpf_map__name(map);
    if (name == nullptr) {
      continue;
    }
    std::string path = pin_root + "/" + name;
    std::error_code ec;
    if (!std::filesystem::exists(path, ec) || ec) {
      continue;
    }
    auto existing = PinnedShape(path);
    if (!existing) {
      continue;
    }
    auto owner = pinned_by.find(name);
    std::string held_by = owner == pinned_by.end()
        ? std::format("the pin left at {} by an earlier load", path)
        : std::format("zone '{}'", owner->second);
    std::string message = DescribePinConflict(
        name, zone, held_by, DeclaredShape(map), *existing);
    if (!message.empty()) {
      return message;
    }
  }
  return {};
}

}  // namespace

BpfCounterMap::BpfCounterMap(int fd) : fd_(fd) {
  if (fd_ < 0) return;
  struct bpf_map_info info = {};
  uint32_t len = sizeof(info);
  if (bpf_obj_get_info_by_fd(fd_, &info, &len) != 0) {
    // A descriptor we hold and cannot describe. Leaving the bound at
    // zero is what makes the caller say so; returning a guess is how
    // counters above the guess stopped being reported at all.
    slots_ = 0;
    return;
  }
  slots_ = info.max_entries;
  ncpus_ = libbpf_num_possible_cpus();
  if (ncpus_ < 1) ncpus_ = 1;
}

auto BpfCounterMap::Read(uint32_t slot) const
    -> std::optional<uint64_t> {
  if (fd_ < 0 || slot >= slots_) return std::nullopt;
  std::vector<uint64_t> per_cpu(static_cast<size_t>(ncpus_), 0);
  if (bpf_map_lookup_elem(fd_, &slot, per_cpu.data()) != 0) {
    return std::nullopt;
  }
  uint64_t total = 0;
  for (uint64_t v : per_cpu) total += v;
  return total;
}

auto DefaultPersistentMapNames() -> std::vector<std::string> {
  // Mirrors emitter.persistent_map_names() for bundles compiled before
  // manifests carried `persistent_maps`. Keep in step with the
  // registry; test_map_lifetime.py reads this list back out of this
  // file and fails when it drifts.
  return {"conntrack", "fwl_nat"};
}

auto ReadPersistentMapNames(std::string_view bundle_dir)
    -> std::vector<std::string> {
  using nlohmann::json;
  std::ifstream mf(std::filesystem::path(bundle_dir) / "manifest.json");
  if (!mf) {
    return DefaultPersistentMapNames();
  }
  std::stringstream ss;
  ss << mf.rdbuf();
  json manifest;
  try {
    manifest = json::parse(ss.str());
  } catch (const std::exception&) {
    return DefaultPersistentMapNames();
  }
  if (!manifest.contains("persistent_maps") ||
      !manifest["persistent_maps"].is_array()) {
    // An older bundle. Falling back rather than sweeping everything
    // matters: treating a pre-upgrade bundle as "nothing persists"
    // would drop the conntrack table on the first reload after a
    // package upgrade, which is precisely the outage this whole
    // mechanism exists to avoid.
    return DefaultPersistentMapNames();
  }
  std::vector<std::string> names;
  for (const auto& n : manifest["persistent_maps"]) {
    if (n.is_string()) {
      names.push_back(n.get<std::string>());
    }
  }
  return names;
}

namespace {

/// Comma-separated, for a message that has to name several things.
auto Join(const std::vector<std::string>& items) -> std::string {
  std::string out;
  for (size_t i = 0; i < items.size(); ++i) {
    out += (i == 0 ? "" : ", ");
    out += items[i];
  }
  return out;
}

/// The attach plan, from an already-parsed manifest.
///
/// The one place that answers "which interfaces does this bundle want
/// its programs on". Both the declared-zone form and the simple
/// `@xdp(<iface>)` form are read here, so no caller has to remember
/// that the second one exists — which is exactly what went wrong when
/// only `manifest["zones"]` was consulted.
auto PlanFromManifest(const nlohmann::json& manifest)
    -> BundleAttachPlan {
  using nlohmann::json;
  BundleAttachPlan plan;
  for (const auto& z : manifest.value("zones", json::array())) {
    std::vector<std::string> ifaces;
    for (const auto& i : z.value("interfaces", json::array())) {
      if (i.is_string()) {
        ifaces.push_back(i.get<std::string>());
      }
    }
    plan.zone_interfaces[z.value("name", std::string{})] =
        std::move(ifaces);
  }
  for (const auto& p : manifest.value("programs", json::array())) {
    std::string zone = p.value("zone", std::string{});
    if (zone.empty()) {
      continue;
    }
    if (!plan.zone_interfaces.contains(zone)) {
      // The simple form (FWL_V04_SPEC.md § 6.2, and § "Hook" of the
      // v0.1 spec, where `@xdp(<interface>)` is spelled out): no zone
      // was declared, so the @xdp argument is a bare interface name
      // and the implicit zone has exactly that one interface.
      // `fwl` writes this row into the manifest itself now; deriving
      // it here as well is what keeps a bundle compiled by an older
      // `fwl` — one already staged at <bundle_dir>/current, which a
      // package upgrade does not recompile — attaching to the
      // interface it names instead of refusing to load.
      plan.zone_interfaces[zone] = {zone};
      continue;
    }
    if (plan.zone_interfaces[zone].empty()) {
      plan.zones_without_interfaces.push_back(zone);
    }
  }
  // Milestone 7 of LAYER7_PHASE1.md: each holding zone's tc companion,
  // which goes on the zone's ports with its XDP program.
  if (auto comps = ParseL7Companions(manifest)) {
    plan.l7_companions = std::move(*comps);
  } else {
    plan.l7_companion_error = comps.error();
  }
  return plan;
}

}  // namespace

auto PlanBundleAttach(std::string_view bundle_dir) -> BundleAttachPlan {
  using nlohmann::json;
  std::ifstream mf(std::filesystem::path(bundle_dir) / "manifest.json");
  if (!mf) {
    return {};
  }
  std::stringstream ss;
  ss << mf.rdbuf();
  try {
    return PlanFromManifest(json::parse(ss.str()));
  } catch (const std::exception&) {
    return {};
  }
}

auto NatCfgMapNames(std::string_view zone)
    -> std::array<std::string, 2> {
  return {std::string("fwl_nat_cfg_") + std::string(zone),
          std::string("fwl_nat_cfg")};
}

auto ManifestStatesMasquerade(std::string_view bundle_dir) -> bool {
  using nlohmann::json;
  std::ifstream mf(std::filesystem::path(bundle_dir) / "manifest.json");
  if (!mf) {
    return false;
  }
  std::stringstream ss;
  ss << mf.rdbuf();
  json manifest;
  try {
    manifest = json::parse(ss.str());
  } catch (const std::exception&) {
    return false;
  }
  for (const auto& p : manifest.value("programs", json::array())) {
    if (p.contains("masquerades")) {
      // One program stating it is enough: `fwl` writes the field for
      // every program or for none, so a single occurrence identifies a
      // manifest that answers the question — and `false` on the other
      // programs is then a real answer, not a missing one.
      return true;
    }
  }
  return false;
}

auto DecidePinFate(std::string_view name,
                   const std::vector<std::string>& persistent,
                   const PinnedMapShape* declared,
                   const PinnedMapShape& existing,
                   PinPolicy policy) -> PinVerdict {
  bool may_persist = false;
  for (const auto& p : persistent) {
    if (p == name) {
      may_persist = true;
      break;
    }
  }
  if (!may_persist) {
    // Numbered, sized or populated by the compilation that pinned it.
    return PinVerdict::kDiscard;
  }
  if (declared == nullptr) {
    // Flow-keyed, but no zone in the incoming bundle uses it. Nothing
    // will read it, nothing will age it out (conntrack GC only runs
    // while a bundle carries the map), and it would be adopted with
    // entries of arbitrary age by whichever later policy re-adds it.
    return PinVerdict::kDiscard;
  }
  bool same = declared->type == existing.type &&
              declared->key_size == existing.key_size &&
              declared->value_size == existing.value_size &&
              declared->max_entries == existing.max_entries &&
              declared->map_flags == existing.map_flags;
  if (same) {
    return PinVerdict::kAdopt;
  }
  // A Services selection map (`fwl_svclb_<id>`) holds nothing of its
  // own: fd derives it from the backend table at every load, before any
  // program attaches, so a reshaped one is discarded on a reload too.
  // Its name is the frontend table's id, which shifts when a table is
  // added before it (a policy's first ipBlock of each family on a
  // dual-stack cluster moves the ids by two), and an IPv4 table's id
  // then names the pin an IPv6 table's selection left, of another
  // size. Deferring would refuse every policy from then on.
  if (name.starts_with("fwl_svclb_")) return PinVerdict::kDiscard;
  // The definition moved — a compiler upgrade that changed a struct or
  // a capacity, or something else pinned at this name. libbpf will
  // refuse to reuse it, so the state is unreachable either way; all
  // that is left to decide is who finds out.
  return policy == PinPolicy::kColdBoot ? PinVerdict::kDiscard
                                        : PinVerdict::kDefer;
}

namespace {

/// The pins the bundle at `bundle_dir` will try to reuse, and the
/// definition each of its zone objects declares for them.
///
/// Opens each zone object WITHOUT loading it: opening resolves the
/// pin-by-name paths and parses the map definitions, which is all this
/// needs, and it runs no verifier and creates no maps. An object that
/// will not even open is skipped — the load proper is where that gets
/// reported.
auto BundlePinnedDeclarations(const std::string& bundle_dir,
                              const std::string& pin_root)
    -> std::map<std::string, PinnedMapShape> {
  using nlohmann::json;
  std::map<std::string, PinnedMapShape> declared;
  std::filesystem::path dir(bundle_dir);
  std::ifstream mf(dir / "manifest.json");
  if (!mf) {
    return declared;
  }
  std::stringstream ss;
  ss << mf.rdbuf();
  json manifest;
  try {
    manifest = json::parse(ss.str());
  } catch (const std::exception&) {
    return declared;
  }
  // Every object in the bundle, not only the zone programs. The egress
  // tracker declares the same pinned `conntrack` map, so a
  // reconciliation that could not see it would be reasoning about a
  // strict subset of what the load is about to reuse.
  std::vector<std::string> objects;
  for (const auto& p : manifest.value("programs", json::array())) {
    if (!p.value("object", json()).is_null()) {
      objects.push_back(p.at("object").get<std::string>());
    }
  }
  auto egress = manifest.value("egress_tracker", json());
  if (egress.is_object() && egress.value("object", json()).is_string()) {
    objects.push_back(egress["object"].get<std::string>());
  }
  // ...and the endpoint programs (IV-A4), which share the same pins.
  for (const auto& p : EndpointProgramEntries(manifest)) {
    if (p.value("object", json()).is_string()) {
      objects.push_back(p["object"].get<std::string>());
    }
  }
  // ...and the XDP NodePort objects, on their zone's @tc_ingress pins.
  for (const auto& a : AccelEntries(manifest)) {
    if (a.value("object", json()).is_string()) {
      objects.push_back(a["object"].get<std::string>());
    }
  }
  for (const auto& object : objects) {
    std::string obj_path = (dir / object).string();
    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    open_opts.pin_root_path = pin_root.c_str();
    struct bpf_object* obj =
        bpf_object__open_file(obj_path.c_str(), &open_opts);
    if (!obj) {
      continue;
    }
    struct bpf_map* map = nullptr;
    bpf_object__for_each_map(map, obj) {
      // Only maps that pin by name can collide with bpffs; an
      // object-private map (fwl_scratch, fwl_stages) has no pin path
      // and must not be mistaken for one that does.
      if (bpf_map__pin_path(map) == nullptr) {
        continue;
      }
      const char* name = bpf_map__name(map);
      if (name == nullptr) {
        continue;
      }
      // First declaration wins. Two zones declaring one pinned name
      // differently is a compile error (_check_bundle_pinned_maps);
      // should one reach here anyway, the load reports it properly.
      declared.emplace(name, DeclaredShape(map));
    }
    bpf_object__close(obj);
  }
  return declared;
}

/// Drop the entries of an adopted conntrack map that the daemon's GC
/// would already have condemned.
///
/// Same rule, same clock: the program stamps last_seen_ns with
/// bpf_ktime_get_ns() (CLOCK_MONOTONIC), which survives a process
/// restart and resets only on reboot — where bpffs is empty and there
/// is nothing to adopt. So the ages an adopted table carries are
/// directly comparable with the ones the incoming program will write.
/// `Key` is ConnKey for `conntrack`, ConnKey6 for `conntrack6`.
template <typename Key>
auto SweepAdoptedConntrack(const std::string& path,
                           uint32_t timeout_s) -> uint32_t {
  if (timeout_s == 0) {
    return 0;
  }
  int fd = bpf_obj_get(path.c_str());
  if (fd < 0) {
    return 0;
  }
  auto now_ns = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
  uint64_t timeout_ns =
      static_cast<uint64_t>(timeout_s) * 1'000'000'000ULL;
  Key key{}, next{};
  ConnValue val{};
  std::vector<Key> stale;
  while (bpf_map_get_next_key(fd, &key, &next) == 0) {
    if (bpf_map_lookup_elem(fd, &next, &val) == 0 &&
        now_ns > val.last_seen_ns &&
        now_ns - val.last_seen_ns > timeout_ns) {
      stale.push_back(next);
    }
    key = next;
  }
  uint32_t evicted = 0;
  for (const auto& k : stale) {
    if (bpf_map_delete_elem(fd, &k) == 0) {
      evicted++;
    }
  }
  ::close(fd);
  return evicted;
}

}  // namespace

auto ReadTablePinOwners(const std::string& path) -> TablePinOwners {
  TablePinOwners owners;
  std::ifstream in(path);
  if (!in) return owners;
  try {
    auto j = nlohmann::json::parse(in);
    if (!j.is_object()) return {};
    for (const auto& [map, table] : j.items()) {
      if (table.is_string()) owners[map] = table.get<std::string>();
    }
  } catch (const std::exception&) {
    return {};
  }
  return owners;
}

auto WriteTablePinOwners(const std::string& path,
                         const std::vector<TableSpec>& specs) -> bool {
  nlohmann::json j = nlohmann::json::object();
  for (const auto& s : specs) {
    if (s.learned || s.map_name.empty()) continue;
    j[s.map_name] = s.name;
  }
  std::error_code ec;
  const auto p = std::filesystem::path(path);
  if (p.has_parent_path()) {
    std::filesystem::create_directories(p.parent_path(), ec);
  }
  const auto tmp = path + ".tmp";
  {
    std::ofstream out(tmp, std::ios::trunc);
    if (!out) return false;
    out << j.dump() << "\n";
    if (!out) return false;
  }
  std::filesystem::rename(tmp, path, ec);
  return !ec;
}

auto DecideTablePinFate(std::string_view incoming_owner,
                        const std::string* previous_owner,
                        bool same_shape) -> PinVerdict {
  if (previous_owner != nullptr && *previous_owner != incoming_owner) {
    return PinVerdict::kDiscard;
  }
  return same_shape ? PinVerdict::kAdopt : PinVerdict::kDiscard;
}

auto ReconcilePinnedMaps(std::string_view bundle_dir,
                         std::string_view pin_root,
                         PinPolicy policy,
                         uint32_t conntrack_timeout_s,
                         const TablePinOwners* table_owners)
    -> PinReconcileReport {
  PinReconcileReport report;
  std::string root(pin_root);
  std::error_code ec;
  std::filesystem::directory_iterator it(root, ec);
  if (ec) {
    // No pin root yet: a first boot, or bpffs freshly mounted. Nothing
    // to reconcile.
    return report;
  }
  auto persistent = ReadPersistentMapNames(bundle_dir);
  auto declared = BundlePinnedDeclarations(std::string(bundle_dir), root);
  // The incoming bundle's fed tables, map name -> table name. A
  // manifest that cannot be read here yields none, and every table pin
  // then takes the generic path below, as it always did; the load
  // proper reports the manifest.
  std::map<std::string, std::string> incoming_tables;
  if (auto specs = ParseTableSpecs(bundle_dir)) {
    for (const auto& spec : *specs) {
      if (!spec.learned && !spec.map_name.empty()) {
        incoming_tables[spec.map_name] = spec.name;
      }
    }
  }

  for (const auto& entry : it) {
    auto name = entry.path().filename().string();
    auto existing = PinnedShape(entry.path().string());
    if (!existing) {
      // Not a map pin we can inspect (a directory, or a pin we cannot
      // open). Leave it: removing what we cannot identify is worse
      // than leaving it, and it cannot be adopted either.
      continue;
    }
    auto found = declared.find(name);
    const PinnedMapShape* want =
        found == declared.end() ? nullptr : &found->second;
    auto verdict = DecidePinFate(name, persistent, want, *existing, policy);
    if (auto t = incoming_tables.find(name);
        t != incoming_tables.end() && want != nullptr &&
        verdict != PinVerdict::kDiscard) {
      const std::string* previous = nullptr;
      if (table_owners != nullptr) {
        if (auto o = table_owners->find(name); o != table_owners->end()) {
          previous = &o->second;
        }
      }
      const bool same = verdict == PinVerdict::kAdopt;
      verdict = DecideTablePinFate(t->second, previous, same);
      if (verdict == PinVerdict::kDiscard) {
        report.tables_rekeyed.push_back(name);
        if (previous != nullptr && *previous != t->second) {
          spdlog::info("pin '{}' held table '{}' and now backs '{}'; "
                       "discarded so the running program never reads "
                       "one table's entries under the other's name",
                       name, *previous, t->second);
        } else {
          spdlog::info("pin '{}' (table '{}') changed shape; discarded "
                       "and refilled from the table's file",
                       name, t->second);
        }
      }
    }
    switch (verdict) {
      case PinVerdict::kDiscard: {
        std::error_code rm_ec;
        std::filesystem::remove(entry.path(), rm_ec);
        report.discarded.push_back(name);
        break;
      }
      case PinVerdict::kAdopt: {
        report.adopted.push_back(name);
        if (policy == PinPolicy::kColdBoot && name == "conntrack") {
          report.conntrack_swept += SweepAdoptedConntrack<ConnKey>(
              entry.path().string(), conntrack_timeout_s);
        }
        if (policy == PinPolicy::kColdBoot && name == "conntrack6") {
          report.conntrack_swept += SweepAdoptedConntrack<ConnKey6>(
              entry.path().string(), conntrack_timeout_s);
        }
        break;
      }
      case PinVerdict::kDefer:
        break;
    }
  }
  return report;
}

auto DescribePinConflict(std::string_view map_name,
                         std::string_view loading_zone,
                         std::string_view owner,
                         const PinnedMapShape& want,
                         const PinnedMapShape& have) -> std::string {
  std::vector<std::string> diffs;
  auto note = [&](std::string_view field, uint32_t a, uint32_t b) {
    if (a != b) {
      diffs.push_back(std::format("{} {} vs {}", field, a, b));
    }
  };
  note("type", want.type, have.type);
  note("key_size", want.key_size, have.key_size);
  note("value_size", want.value_size, have.value_size);
  note("max_entries", want.max_entries, have.max_entries);
  note("map_flags", want.map_flags, have.map_flags);
  if (diffs.empty()) {
    return {};
  }
  std::string joined;
  for (size_t i = 0; i < diffs.size(); ++i) {
    joined += (i == 0 ? "" : ", ");
    joined += diffs[i];
  }
  return std::format(
      "zone '{}' declares map '{}' differently from {}, which holds "
      "the same pinned name: {}. A pinned name is ONE kernel map, so "
      "libbpf refuses to reuse a pin whose definition differs "
      "(-EINVAL, \"parameter mismatch\"). If this map holds per-zone "
      "state its name must carry the zone; if it is bundle-wide "
      "state, every zone must declare it identically (size it from a "
      "constant, not from a per-zone rule or counter count).",
      loading_zone, map_name, owner, joined);
}

auto CloseZoneBundle(ZoneBundleHandles& handles) -> void {
  for (auto* obj : handles.objs) {
    if (obj != nullptr) {
      bpf_object__close(obj);
    }
  }
  // Closed, not detached — the same contract as the zone objects above.
  // On a hot reload the incoming tracker has already replaced this
  // filter in place (one fixed handle/priority), so detaching here
  // would tear down the NEW one and leave the box's own flows
  // untracked with a load that said "ok".
  CloseEgressTracker(handles.egress);
  // Closed and not detached, for the same reason.
  CloseL7Companions(handles.l7_companions);
  handles.l7_companions = {};
  handles.egress.ifindexes.clear();
  handles.egress.interfaces.clear();
  handles.egress.created_qdisc.clear();
  handles.objs.clear();
  handles.programs.clear();
  handles.conntrack_fd = -1;
  handles.conntrack6_fd = -1;
  handles.nat_fd = -1;
  handles.nat6_fd = -1;
  handles.nat_stats_fd = -1;
  handles.route_stats_fd = -1;
  handles.neigh_wanted_fd = -1;
  handles.legacy_nat_cfg = false;
  // The fds were the objects' own and are closed with them above.
  handles.table_fds.clear();
  handles.tables.clear();
  handles.table_aliases.clear();
  // Closed and not detached, like the zone programs: on a reload the
  // endpoints have already been moved onto the incoming programs.
  handles.endpoint_programs.clear();
  handles.endpoint_zones.clear();
  handles.endpoint_map_fd = -1;
  handles.endpoint_map_max = 0;
  handles.endpoint_addr4_fd = -1;
  handles.endpoint_addr6_fd = -1;
  handles.endpoint_stats_fd = -1;
  handles.endpoint_addr_max = 0;
  handles.endpoint_delivers = false;
  handles.endpoint_source_checked.clear();
  handles.endpoint_guard_fd = -1;
  handles.svc_stats_fd = -1;
  handles.drop_events_fd = -1;
  handles.drop_stats_fd = -1;
  handles.flow_events_fd = -1;
  handles.flow_stats_fd = -1;
  handles.l7_ring_fds.fill(-1);
  handles.l7_cfg_fd = -1;
  handles.l7_stats_fd = -1;
  handles.l7_local4_fd = -1;
  handles.l7_local6_fd = -1;
  handles.l7_hop_fd = -1;
  handles.l7_inject_fd = -1;
  handles.l7_seal_fd = -1;
  handles.l7_local_written.clear();
  handles.l7_manifest = nullptr;
  handles.endpoint_zone_ids.clear();
  handles.zone_ids.clear();
  handles.endpoint_nat_cfg.clear();
  handles.endpoint_nat6_cfg.clear();
  // Closed and not detached: on a reload fd has already replaced them
  // on the cgroup with the incoming bundle's (f/sockets.h).
  handles.sock_programs.clear();
  handles.sock_zone.clear();
  handles.sock_cfg_fd = -1;
  handles.sock_stats_fd = -1;
}

// See bpf_loader.h for what these two are for.
auto RunningKernelRelease() -> std::string {
  struct utsname u = {};
  if (::uname(&u) != 0) return {};
  return u.release;
}

auto RefuseL7Bundle(const nlohmann::json& manifest, bool l7_enabled)
    -> std::optional<std::string> {
  if (!manifest.contains("l7") || manifest["l7"].is_null()) {
    return std::nullopt;
  }
  const auto& l7 = manifest["l7"];
  if (l7_enabled) {
    const auto abi = l7.is_object() && l7.contains("abi") &&
                             l7["abi"].is_number_integer()
                         ? l7["abi"].get<int64_t>()
                         : int64_t{0};
    if (abi != l7::kEventVersion) {
      return std::format(
          "this bundle's park writes copy events of layout {}, and this "
          "fwd and its f-l7 read layout {}. Recompile the policy with "
          "the fwl of this release.",
          abi, l7::kEventVersion);
    }
    return std::nullopt;
  }
  std::string zones;
  if (manifest["l7"].is_object() && manifest["l7"].contains("zones") &&
      manifest["l7"]["zones"].is_object()) {
    for (const auto& [name, _] : manifest["l7"]["zones"].items()) {
      zones += (zones.empty() ? "" : ", ") + name;
    }
  }
  // Said for the person who just wrote a rule on a name: what is off,
  // how to turn it on, and that nothing changed meanwhile.
  return std::format(
      "filtering by name is off on this box, and this policy decides "
      "connections by name (tls.sni or http.host rules in zone{} {}). "
      "Nothing was changed: the policy that was running still is. Turn "
      "name filtering on with `einheit-f set l7 on` (or Policy, Names in "
      "the console; fd.yaml `l7: enabled: true`), then apply the policy "
      "again. A connection held for a name with nobody to decide it "
      "would wait until its client gave up, which is why the policy is "
      "refused rather than loaded.",
      zones.find(',') == std::string::npos ? "" : "s",
      zones.empty() ? std::string{"?"} : zones);
}

auto KernelAtLeast(const std::string& release, const std::string& floor)
    -> bool {
  auto parts = [](const std::string& text) {
    std::vector<int> out;
    int value = 0;
    bool seen = false;
    for (char c : text) {
      if (c >= '0' && c <= '9') {
        value = value * 10 + (c - '0');
        seen = true;
        continue;
      }
      if (seen) out.push_back(value);
      value = 0;
      seen = false;
      // Only the leading dotted numbers are a version; `6.18.43-rk` is
      // three components, not four.
      if (c != '.') break;
    }
    if (seen) out.push_back(value);
    return out;
  };
  auto have = parts(release);
  auto want = parts(floor);
  if (have.empty() || want.empty()) return true;
  for (std::size_t i = 0; i < want.size(); ++i) {
    int h = i < have.size() ? have[i] : 0;
    if (h != want[i]) return h > want[i];
  }
  return true;
}

namespace {

// What every object of the bundle does once it is loaded, XDP or tc:
// capture the shared conntrack fd, fill geoip tries, reconcile its
// tables against their files, and record the fds the write path uses.
// One body for both kinds, so a table only a tc program matches is
// filled exactly as one an XDP program matches. Returns the message of
// a failed table write, or nothing.
auto SyncObjectMaps(
    struct bpf_object* obj, const GeoipTries& geoip,
    std::set<std::string>& geoip_done,
    const std::map<std::string, std::vector<TableRow>>& table_entries,
    std::set<std::string>& table_done,
    const std::map<std::string, TableSpec>& table_spec,
    const std::vector<TableSpec>& table_specs, ZoneBundleHandles& handles)
    -> std::optional<std::string> {
  // Capture the shared conntrack fd from whichever zone defines it.
  if (handles.conntrack_fd < 0) {
    int ct = FindMap(obj, "conntrack");
    if (ct >= 0) handles.conntrack_fd = ct;
  }
  if (handles.conntrack6_fd < 0) {
    int ct6 = FindMap(obj, "conntrack6");
    if (ct6 >= 0) handles.conntrack6_fd = ct6;
  }
  // The Layer 7 park's maps: pinned, so every object of the bundle holds
  // the same ones; taken from the first that has them, a zone's @xdp
  // object or an endpoints zone's @tc_ingress one (fwl's milestone 5).
  for (size_t r = 0; r < l7::kRingMaps.size(); ++r) {
    if (handles.l7_ring_fds.at(r) < 0) {
      handles.l7_ring_fds.at(r) =
          FindMap(obj, std::string(l7::kRingMaps.at(r)).c_str());
    }
  }
  if (handles.l7_cfg_fd < 0) {
    handles.l7_cfg_fd = FindMap(obj, std::string(l7::kCfgMap).c_str());
  }
  if (handles.l7_stats_fd < 0) {
    handles.l7_stats_fd = FindMap(obj, std::string(l7::kStatsMap).c_str());
  }
  if (handles.l7_local4_fd < 0) {
    handles.l7_local4_fd =
        FindMap(obj, std::string(l7::kLocalMap4).c_str());
  }
  if (handles.l7_local6_fd < 0) {
    handles.l7_local6_fd =
        FindMap(obj, std::string(l7::kLocalMap6).c_str());
  }
  if (handles.l7_hop_fd < 0) {
    handles.l7_hop_fd = FindMap(obj, std::string(l7::kHopMap).c_str());
  }
  if (handles.l7_inject_fd < 0) {
    handles.l7_inject_fd =
        FindMap(obj, std::string(l7::kInjectMap).c_str());
  }
  if (handles.l7_seal_fd < 0) {
    handles.l7_seal_fd = FindMap(obj, std::string(l7::kSealMap).c_str());
  }

  // Populate this object's geoip LPM tries from the bundle's
  // geoip.json (no-op for bundles without geoip() calls).
  for (const auto& [map_name, entries] : geoip) {
    PopulateGeoipTrie(obj, map_name, entries, geoip_done);
  }

  // Reconcile this object's table tries against what their source
  // files hold. A diff rather than a clear-and-refill, so a trie
  // adopted from a pin never passes through empty on its way to the
  // new contents -- see SyncTableTrie. On a cold boot the map is
  // fresh and the diff is simply every insert.
  //
  // A failure here IS a load failure and not a feed failure: the
  // file was read successfully in the preflight above, so anything
  // going wrong now is the kernel refusing a write to a map this
  // bundle declared.
  for (const auto& [map_name, entries] : table_entries) {
    if (table_done.contains(map_name)) {
      continue;
    }
    int tfd = FindMap(obj, map_name.c_str());
    if (tfd < 0) {
      // This zone's object does not declare the trie -- normal, for
      // a table only another zone matches against.
      continue;
    }
    table_done.insert(map_name);
    auto synced = SyncTableMap(tfd, table_spec.at(map_name), entries);
    if (!synced) {
      return synced.error().message;
    }
    spdlog::info(
        "table map '{}': {} added, {} updated, {} removed, {} already "
        "present",
        map_name, synced->added, synced->updated, synced->removed,
        synced->unchanged);
  }
  // Services: each selection map this object declares, derived from
  // its backend table's rows as just read -- before any program is
  // attached, so a frontend is translatable from the first packet. A
  // diff, as the tables are: an adopted map is rewritten in place and
  // a service whose backends are gone loses its entry.
  for (const auto& spec : table_specs) {
    if (spec.shape != TableKeyShape::kService || spec.lb_map.empty() ||
        table_done.contains(spec.lb_map)) {
      continue;
    }
    int lfd = FindMap(obj, spec.lb_map.c_str());
    if (lfd < 0) continue;
    table_done.insert(spec.lb_map);
    std::map<TableKey, uint32_t> rows;
    for (const auto& b : table_specs) {
      if (b.name != spec.backends) continue;
      if (auto it = table_entries.find(b.map_name);
          it != table_entries.end()) {
        for (const auto& r : it->second) rows[r.key] = 0;
      }
    }
    auto lb = MakeBpfSvcLbMap(lfd);
    auto synced = SyncSvcLb(*lb, spec.slots, rows, nullptr, spec.v6);
    if (!synced) {
      return std::format("selection map '{}' of table '{}': {}",
                         spec.lb_map, spec.name, synced.error());
    }
    handles.table_fds[spec.lb_map] = lfd;
    spdlog::info("services '{}': {} selection tables written, {} removed "
                 "({} slots each)",
                 spec.name, synced->written, synced->erased, spec.slots);
  }
  // Every table map this object declares, fed or learned, so the
  // write path and `table list` hold the fd the program reads. The
  // first object to declare a pinned name owns the fd; every other
  // object resolved the same pin to the same kernel map.
  for (const auto& spec : table_specs) {
    if (spec.map_name.empty() ||
        handles.table_fds.contains(spec.map_name)) {
      continue;
    }
    int tfd = FindMap(obj, spec.map_name.c_str());
    if (tfd >= 0) {
      handles.table_fds[spec.map_name] = tfd;
    }
  }
  return std::nullopt;
}

/// A failed step of LoadEndpointPrograms: the code and the message the
/// caller's rollback reports.
using LoadFailure = std::optional<std::pair<BpfError, std::string>>;

auto Failed(std::string message) -> LoadFailure {
  return std::pair{BpfError::kLoadFailed, std::move(message)};
}

/// XDP NodePort acceleration: load each zone's XDP object into
/// `handles`, after the zone's tc objects and under the same pin root,
/// so its maps are the zone's @tc_ingress object's own -- counters, the
/// address slot, the Services and NAT state. Attached to nothing here:
/// `fd` puts it on the zone's endpoints (f/endpoints.h). A zone the
/// manifest marks inactive is recorded with its reason. An active entry
/// with no compiled object refuses the bundle, as an endpoint program
/// with none does: the policy says it accelerates and could not.
auto LoadAccelPrograms(
    const nlohmann::json& manifest, const std::filesystem::path& dir,
    std::string_view bundle_dir, const std::string& pin_root_str,
    std::map<std::string, std::string>& pinned_by,
    ZoneBundleHandles& handles,
    const std::function<std::optional<std::string>(struct bpf_object*)>&
        sync_object) -> LoadFailure {
  using nlohmann::json;
  for (const auto& a : AccelEntries(manifest)) {
    const std::string zone = a.value("zone", std::string{});
    if (zone.empty()) {
      return Failed(std::format("bundle {}: accelerate entry {} names no "
                                "zone", bundle_dir, a.dump()));
    }
    if (!a.value("active", false)) {
      handles.accel_inactive[zone] = a.value("reason", std::string{});
      spdlog::info("endpoints zone '{}' asks for XDP acceleration and has "
                   "no XDP object: {}", zone,
                   handles.accel_inactive[zone]);
      continue;
    }
    if (!a.value("object", json()).is_string()) {
      return Failed(std::format(
          "bundle {}: endpoints zone '{}' has no compiled XDP object -- "
          "recompile the bundle on a host with clang", bundle_dir, zone));
    }
    const std::string obj_path =
        (dir / a["object"].get<std::string>()).string();
    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    open_opts.pin_root_path = pin_root_str.c_str();
    struct bpf_object* obj =
        bpf_object__open_file(obj_path.c_str(), &open_opts);
    if (!obj) return Failed(std::format("open {} failed", obj_path));
    const std::string label = zone + "_xdp";
    int err = bpf_object__load(obj);
    if (err) {
      std::string conflict =
          ExplainPinConflict(obj, pin_root_str, label, pinned_by);
      bpf_object__close(obj);
      return Failed(
          std::format("load {} failed: {}", obj_path,
                      conflict.empty() ? std::strerror(-err) : conflict));
    }
    handles.objs.push_back(obj);
    RecordPinnedMaps(obj, pin_root_str, label, pinned_by);
    const std::string entry = a.value("program", std::string{
        kAccelProgramName});
    struct bpf_program* prog =
        bpf_object__find_program_by_name(obj, entry.c_str());
    if (!prog) {
      return Failed(std::format("no {} entry in {}", entry, obj_path));
    }
    AccelProgram ap;
    ap.zone = zone;
    ap.prog_fd = bpf_program__fd(prog);
    ap.name = bpf_program__name(prog);
    struct bpf_prog_info pinfo = {};
    uint32_t plen = sizeof(pinfo);
    if (bpf_prog_get_info_by_fd(ap.prog_fd, &pinfo, &plen) == 0) {
      ap.prog_id = pinfo.id;
    }
    ap.stats_fd = FindMap(
        obj, a.value("stats", std::string{"fwl_xdp_stats"}).c_str());
    if (auto failed = sync_object(obj)) {
      return std::pair{BpfError::kMapUpdateFailed, *failed};
    }
    spdlog::info("loaded endpoints zone '{}' XDP object ({}, prog id {}); "
                 "attached in driver mode with the zone's endpoints", zone,
                 ap.name, ap.prog_id);
    handles.accel_programs.push_back(std::move(ap));
  }
  return std::nullopt;
}

/// IV-A4: load the bundle's endpoint programs into `handles`. Loaded
/// with the bundle and under the same pin root, so they share its
/// conntrack, its tables and the endpoint map -- and attached to
/// nothing: `fd` puts them on an interface when it is told to
/// (f/endpoints.h). A declared program with no compiled object is a
/// refused load, for the reason a zone program with none is: a policy
/// that says it polices endpoints and cannot must not report that it
/// does. `sync_object` is LoadZoneBundle's per-object table sync.
auto LoadEndpointPrograms(
    const nlohmann::json& manifest, const std::filesystem::path& dir,
    std::string_view bundle_dir, const std::string& pin_root_str,
    std::map<std::string, std::string>& pinned_by,
    ZoneBundleHandles& handles,
    const std::function<std::optional<std::string>(struct bpf_object*)>&
        sync_object) -> LoadFailure {
  using nlohmann::json;
  if (!manifest.contains("endpoints") || !manifest["endpoints"].is_object()) {
    return std::nullopt;
  }
  const auto& em = manifest["endpoints"];
  for (const auto& z : em.value("zones", json::array())) {
    if (z.is_string()) handles.endpoint_zones.push_back(z.get<std::string>());
  }
  handles.endpoint_map_max = em.value("max", 0u);
  const std::string map_name =
      em.value("map", json()).is_string() ? em["map"].get<std::string>()
                                          : std::string{};
  // IV-A3: the address maps, when some program delivers to an endpoint,
  // and the zone ids an address entry is filed under.
  std::string addr4_name;
  std::string addr6_name;
  std::string stats_name;
  std::string guard_name;
  if (em.contains("addr_maps") && em["addr_maps"].is_object()) {
    const auto& am = em["addr_maps"];
    addr4_name = am.value("v4", std::string{});
    addr6_name = am.value("v6", std::string{});
    stats_name = am.value("stats", json()).is_string()
                     ? am["stats"].get<std::string>()
                     : std::string{};
    guard_name = am.value("guard", json()).is_string()
                     ? am["guard"].get<std::string>()
                     : std::string{};
  }
  for (const auto& z : em.value("source_check", json::array())) {
    if (z.is_string()) {
      handles.endpoint_source_checked.push_back(z.get<std::string>());
    }
  }
  handles.endpoint_addr_max = em.value("addr_max", 0u);
  if (manifest.contains("zone_ids") && manifest["zone_ids"].is_object()) {
    for (const auto& z : handles.endpoint_zones) {
      if (manifest["zone_ids"].contains(z) &&
          manifest["zone_ids"][z].is_number_unsigned()) {
        handles.endpoint_zone_ids[z] =
            manifest["zone_ids"][z].get<uint32_t>();
      }
    }
  }
  // Masquerade: zone -> the address slot of each of its objects.
  std::map<std::string, std::vector<std::string>> nat_cfg_names;
  std::map<std::string, std::vector<std::string>> nat6_cfg_names;
  // `nat6` likewise, for the slots of the zone's IPv6 address.
  auto read_slots = [&em](const char* key, auto* into) {
    if (!em.contains(key) || !em[key].is_object()) return;
    for (const auto& [z, names] : em[key].items()) {
      if (!names.is_array()) continue;
      for (const auto& n : names) {
        if (n.is_string()) (*into)[z].push_back(n.get<std::string>());
      }
    }
  };
  read_slots("nat", &nat_cfg_names);
  read_slots("nat6", &nat6_cfg_names);
  for (const auto& p : EndpointProgramEntries(manifest)) {
    const std::string zone = p.value("zone", std::string{});
    const std::string hook_name = p.value("hook", std::string{});
    if (zone.empty() ||
        (hook_name != "tc_ingress" && hook_name != "tc_egress")) {
      return Failed(
          std::format("bundle {}: endpoint program entry {} names no "
                      "zone or no tc hook", bundle_dir, p.dump()));
    }
    if (!p.value("object", json()).is_string()) {
      return Failed(
          std::format("bundle {}: endpoints zone '{}' {} has no compiled "
                      "object -- recompile the bundle on a host with "
                      "clang", bundle_dir, zone, hook_name));
    }
    const std::string obj_path =
        (dir / p["object"].get<std::string>()).string();
    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    open_opts.pin_root_path = pin_root_str.c_str();
    struct bpf_object* obj =
        bpf_object__open_file(obj_path.c_str(), &open_opts);
    if (!obj) {
      return Failed(std::format("open {} failed", obj_path));
    }
    const std::string label = zone + "_" + hook_name;
    int err = bpf_object__load(obj);
    if (err) {
      std::string conflict =
          ExplainPinConflict(obj, pin_root_str, label, pinned_by);
      bpf_object__close(obj);
      return Failed(
          std::format("load {} failed: {}", obj_path,
                      conflict.empty() ? std::strerror(-err) : conflict));
    }
    handles.objs.push_back(obj);
    RecordPinnedMaps(obj, pin_root_str, label, pinned_by);
    const std::string entry =
        p.value("program", std::string{"fwl_" + hook_name});
    struct bpf_program* prog =
        ResolveZoneEntryProgram(obj, label, entry.c_str());
    if (!prog) {
      return Failed(std::format("no {} / fwl_stage_0 entry in {}", entry,
                                obj_path));
    }
    EndpointProgram ep;
    ep.zone = zone;
    ep.hook = hook_name == "tc_ingress" ? TcHook::kIngress
                                        : TcHook::kEgress;
    ep.prog_fd = bpf_program__fd(prog);
    ep.name = bpf_program__name(prog);
    struct bpf_prog_info pinfo = {};
    uint32_t plen = sizeof(pinfo);
    if (bpf_prog_get_info_by_fd(ep.prog_fd, &pinfo, &plen) == 0) {
      ep.prog_id = pinfo.id;
    }
    ep.counters_fd = FindMap(obj, ("fwl_counters_" + label).c_str());
    ep.verdicts_fd = FindMap(obj, ("fwl_verdicts_" + label).c_str());
    ep.counters = ReadCounterTable(
        dir / p.value("source", zone + "." + hook_name + ".bpf.c"));
    ep.rules = ParseRuleTable(p, label);
    if (auto failed = sync_object(obj)) {
      return std::pair{BpfError::kMapUpdateFailed, *failed};
    }
    if (!map_name.empty() && handles.endpoint_map_fd < 0) {
      handles.endpoint_map_fd = FindMap(obj, map_name.c_str());
    }
    // Pinned by name, so whichever object declares them first holds the
    // one kernel map every delivering object reads.
    if (!addr4_name.empty() && handles.endpoint_addr4_fd < 0) {
      handles.endpoint_addr4_fd = FindMap(obj, addr4_name.c_str());
    }
    if (!addr6_name.empty() && handles.endpoint_addr6_fd < 0) {
      handles.endpoint_addr6_fd = FindMap(obj, addr6_name.c_str());
    }
    if (!stats_name.empty() && handles.endpoint_stats_fd < 0) {
      handles.endpoint_stats_fd = FindMap(obj, stats_name.c_str());
    }
    if (!guard_name.empty() && handles.endpoint_guard_fd < 0) {
      handles.endpoint_guard_fd = FindMap(obj, guard_name.c_str());
    }
    // Shared by every object of a Services zone, both families.
    if (handles.svc_stats_fd < 0) {
      handles.svc_stats_fd = FindMap(obj, "fwl_svc_stats");
    }
    // Pinned by name: one ring and one tally for every recording object.
    if (handles.drop_events_fd < 0) {
      handles.drop_events_fd = FindMap(obj, "fwl_drop_events");
    }
    if (handles.drop_stats_fd < 0) {
      handles.drop_stats_fd = FindMap(obj, "fwl_drop_stats");
    }
    if (handles.flow_events_fd < 0) {
      handles.flow_events_fd = FindMap(obj, "fwl_flow_events");
    }
    if (handles.flow_stats_fd < 0) {
      handles.flow_stats_fd = FindMap(obj, "fwl_flow_stats");
    }
    if (p.value("delivers", json::array()).is_array() &&
        !p["delivers"].empty()) {
      handles.endpoint_delivers = true;
    }
    // The tc NAT shares the XDP NAT's table and tally: NatMgr sweeps
    // and reports them whichever kind of object declared them.
    if (handles.nat_fd < 0) {
      int nf = FindMap(obj, "fwl_nat");
      if (nf >= 0) handles.nat_fd = nf;
    }
    if (handles.nat_stats_fd < 0) {
      int ns = FindMap(obj, "fwl_nat_stats");
      if (ns >= 0) handles.nat_stats_fd = ns;
    }
    if (handles.nat6_fd < 0) {
      int nf6 = FindMap(obj, "fwl_nat6");
      if (nf6 >= 0) handles.nat6_fd = nf6;
    }
    if (auto it = nat_cfg_names.find(zone); it != nat_cfg_names.end()) {
      for (const auto& name : it->second) {
        int cfg = FindMap(obj, name.c_str());
        if (cfg >= 0) handles.endpoint_nat_cfg[zone].push_back(cfg);
      }
    }
    if (auto it = nat6_cfg_names.find(zone); it != nat6_cfg_names.end()) {
      for (const auto& name : it->second) {
        int cfg = FindMap(obj, name.c_str());
        if (cfg >= 0) handles.endpoint_nat6_cfg[zone].push_back(cfg);
      }
    }
    spdlog::info("loaded endpoints zone '{}' {} ({}, prog id {}); "
                 "attached at runtime", zone, hook_name, ep.name,
                 ep.prog_id);
    handles.endpoint_programs.push_back(std::move(ep));
  }
  if (!map_name.empty() && handles.endpoint_map_fd < 0) {
    return Failed(
        std::format("bundle {}: the manifest names endpoint map '{}' and "
                    "no endpoint object declares it, so `pkt.endpoint` "
                    "would read world for every pod", bundle_dir,
                    map_name));
  }
  if ((!addr4_name.empty() && handles.endpoint_addr4_fd < 0) ||
      (!addr6_name.empty() && handles.endpoint_addr6_fd < 0)) {
    return Failed(
        std::format("bundle {}: the manifest names endpoint address maps "
                    "'{}' / '{}' and no endpoint object declares them, so "
                    "every delivery would fall to the stack", bundle_dir,
                    addr4_name, addr6_name));
  }
  // A translating zone with no address slot would translate to nothing
  // and say so on every packet; refusing the load says why first.
  for (const auto& [zone, names] : nat_cfg_names) {
    if (handles.endpoint_nat_cfg[zone].size() != names.size()) {
      return Failed(
          std::format("bundle {}: endpoints zone '{}' translates sources "
                      "and its objects do not all declare its address "
                      "slot", bundle_dir, zone));
    }
  }
  for (const auto& [zone, names] : nat6_cfg_names) {
    if (handles.endpoint_nat6_cfg[zone].size() != names.size()) {
      return Failed(
          std::format("bundle {}: endpoints zone '{}' translates IPv6 "
                      "sources and its objects do not all declare its "
                      "IPv6 address slot", bundle_dir, zone));
    }
  }
  // A zone whose source check reads maps no object declares would drop
  // everything its pods send; refusing the load says why first.
  if (!handles.endpoint_source_checked.empty() &&
      (handles.endpoint_addr4_fd < 0 || handles.endpoint_addr6_fd < 0)) {
    return Failed(
        std::format("bundle {}: endpoints zone(s) check their pods' "
                    "source addresses and no endpoint object declares "
                    "the address maps", bundle_dir));
  }
  return std::nullopt;
}

/// Socket-level Services: load the bundle's socket object -- four cgroup
/// programs over the Services maps the endpoint objects declared, which
/// the common pin root resolves to the same kernel maps -- into
/// `handles`, attached to nothing: `fd` puts them on its cgroup once
/// the namespace cookie is written (f/sockets.h). A declared object
/// that did not compile is refused, as an endpoint object is: a policy
/// that says it translates the node's sockets and cannot must not load
/// as if it did.
auto LoadSocketPrograms(
    const nlohmann::json& manifest, const std::filesystem::path& dir,
    std::string_view bundle_dir, const std::string& pin_root_str,
    std::map<std::string, std::string>& pinned_by,
    ZoneBundleHandles& handles,
    const std::function<std::optional<std::string>(struct bpf_object*)>&
        sync_object) -> LoadFailure {
  using nlohmann::json;
  if (!manifest.contains("sockets") || !manifest["sockets"].is_object()) {
    return std::nullopt;
  }
  const auto& sm = manifest["sockets"];
  if (!sm.value("object", json()).is_string()) {
    return Failed(std::format(
        "bundle {}: the socket object (sockets = host) was not compiled "
        "-- recompile the bundle on a host with clang", bundle_dir));
  }
  const std::string obj_path =
      (dir / sm["object"].get<std::string>()).string();
  LIBBPF_OPTS(bpf_object_open_opts, open_opts);
  open_opts.pin_root_path = pin_root_str.c_str();
  struct bpf_object* obj =
      bpf_object__open_file(obj_path.c_str(), &open_opts);
  if (!obj) {
    return Failed(std::format("open {} failed", obj_path));
  }
  const std::string label = "sockets";
  if (int err = bpf_object__load(obj); err) {
    std::string conflict =
        ExplainPinConflict(obj, pin_root_str, label, pinned_by);
    bpf_object__close(obj);
    return Failed(std::format(
        "load {} failed: {}", obj_path,
        conflict.empty() ? std::strerror(-err) : conflict));
  }
  handles.objs.push_back(obj);
  RecordPinnedMaps(obj, pin_root_str, label, pinned_by);
  const auto progs = sm.value("programs", json::object());
  for (auto hook : {SockHook::kConnect4, SockHook::kSendmsg4,
                    SockHook::kRecvmsg4, SockHook::kGetpeername4,
                    SockHook::kConnect6, SockHook::kSendmsg6,
                    SockHook::kRecvmsg6, SockHook::kGetpeername6}) {
    const std::string key{SockHookName(hook)};
    // The IPv6 four are there only when the zone names `services6`.
    if (IsSockHook6(hook) && !progs.contains(key)) continue;
    const std::string name = progs.value(key, std::string{});
    struct bpf_program* prog =
        name.empty() ? nullptr
                     : bpf_object__find_program_by_name(obj, name.c_str());
    if (prog == nullptr) {
      return Failed(std::format("bundle {}: the socket object has no {} "
                                "program ('{}')", bundle_dir, key, name));
    }
    SockProgram sp;
    sp.hook = hook;
    sp.prog_fd = bpf_program__fd(prog);
    sp.name = bpf_program__name(prog);
    struct bpf_prog_info pinfo = {};
    uint32_t plen = sizeof(pinfo);
    if (bpf_prog_get_info_by_fd(sp.prog_fd, &pinfo, &plen) == 0) {
      sp.prog_id = pinfo.id;
    }
    handles.sock_programs.push_back(std::move(sp));
  }
  if (auto failed = sync_object(obj)) {
    return std::pair{BpfError::kMapUpdateFailed, *failed};
  }
  handles.sock_zone = sm.value("zone", std::string{});
  handles.sock_cfg_fd =
      FindMap(obj, sm.value("config", std::string{"fwl_sock_cfg"}).c_str());
  handles.sock_stats_fd = FindMap(
      obj, sm.value("stats", std::string{"fwl_sock_stats"}).c_str());
  if (handles.sock_cfg_fd < 0) {
    return Failed(std::format("bundle {}: the socket object declares no "
                              "configuration map, so nothing would say "
                              "whose sockets to translate", bundle_dir));
  }
  spdlog::info("loaded the socket object for zone '{}' ({} programs); "
               "attached to a cgroup by fd", handles.sock_zone,
               handles.sock_programs.size());
  return std::nullopt;
}

// The XDP modes planned before a zone's ports are attached
// (f/xdp_modes.h).
struct XdpAttachPlan {
  bool features_known = false;
  // Ports whose driver refused a native attach on the load before.
  std::set<int> native_refused;
  std::map<int, XdpPortCaps> caps;
  std::map<int, XdpGenericReason> generic;

  // Generic from the start: the plan says so, or the port has no
  // native XDP to try.
  auto WantGeneric(int idx) const -> bool {
    auto it = caps.find(idx);
    return generic.contains(idx) || (it != caps.end() && !it->second.native);
  }
};

// A native port redirecting to one whose driver cannot take a frame
// from native XDP loses every forwarded frame without a trace, which is
// the home box with an Intel LAN port and a Realtek WAN port. This
// finds those ports before the attach, from the manifest's redirects
// and the kernel's XDP features.
//
// The kernel's version, not the answer, says whether the features can
// be asked: before 6.3 libbpf reports none for every device, which is
// also what a device without XDP reports on 6.3.
//
// Asked again before each zone's ports are attached, the zones it
// redirects to first (XdpAttachOrder): a port this load has attached
// (`attached`) is native only if it runs native now, and its features
// are read with its program on it, which is when a virtio_net port
// says it takes redirected frames. `refused` are the ports whose native
// attach this load saw refused.
auto PlanXdpAttach(const nlohmann::json& manifest,
                   const std::map<std::string, std::vector<int>>& zone_ifs,
                   const ZoneBundleHandles* replace,
                   const std::set<int>& attached, const std::set<int>& refused)
    -> XdpAttachPlan {
  using nlohmann::json;
  XdpAttachPlan plan;
  plan.features_known = KernelAtLeast(RunningKernelRelease(), "6.3");
  std::vector<XdpZoneEdges> edges;
  for (const auto& p : manifest.value("programs", json::array())) {
    if (p.value("object", json()).is_null()) continue;
    auto it = zone_ifs.find(p.value("zone", std::string{}));
    if (it == zone_ifs.end()) continue;
    XdpZoneEdges z;
    z.zone = it->first;
    z.ifindexes = it->second;
    for (const auto& d : p.value("redirects_to", json::array())) {
      if (d.is_string()) z.redirects_to.push_back(d.get<std::string>());
    }
    edges.push_back(std::move(z));
  }
  // What the load before this one learned. On a kernel without the
  // feature query that is the only way to know, and planning with it
  // keeps a reload from moving a port to native and straight back.
  if (replace != nullptr) {
    for (const auto& r : replace->xdp_ports) {
      if (r.native_refused) plan.native_refused.insert(r.ifindex);
    }
  }
  for (const auto& z : edges) {
    for (int idx : z.ifindexes) {
      auto caps = QueryXdpPortCaps(idx, plan.features_known);
      if (attached.contains(idx)) {
        caps.native = caps.runs_native;
      } else {
        caps.native = !plan.native_refused.contains(idx) &&
                      !refused.contains(idx) &&
                      (!caps.features_known ||
                       (caps.features & kXdpActBasic) != 0);
      }
      plan.caps[idx] = caps;
    }
  }
  plan.generic = PlanGenericPorts(edges, plan.caps);
  return plan;
}

// The manifest's program entries in the order their zones are
// attached: each after the zones it redirects to (XdpAttachOrder).
auto ProgramsInAttachOrder(const nlohmann::json& manifest)
    -> std::vector<nlohmann::json> {
  using nlohmann::json;
  std::vector<json> programs;
  std::vector<XdpZoneEdges> edges;
  for (const auto& p : manifest.value("programs", json::array())) {
    programs.push_back(p);
    if (!p.is_object()) continue;
    XdpZoneEdges z;
    z.zone = p.value("zone", std::string{});
    for (const auto& d : p.value("redirects_to", json::array())) {
      if (d.is_string()) z.redirects_to.push_back(d.get<std::string>());
    }
    edges.push_back(std::move(z));
  }
  std::map<std::string, size_t> rank;
  const auto order = XdpAttachOrder(edges);
  for (size_t i = 0; i < order.size(); ++i) rank.emplace(order[i], i);
  auto rank_of = [&](const json& p) {
    if (!p.is_object()) return order.size();
    auto it = rank.find(p.value("zone", std::string{}));
    return it == rank.end() ? order.size() : it->second;
  };
  std::ranges::stable_sort(programs, {}, rank_of);
  return programs;
}

// `programs` back in the order the manifest lists their zones.
auto RestoreManifestOrder(const nlohmann::json& manifest,
                          std::vector<ZoneProgramHandle>& programs)
    -> void {
  std::map<std::string, size_t> rank;
  size_t i = 0;
  for (const auto& p : manifest.value("programs", nlohmann::json::array())) {
    if (p.is_object()) rank.emplace(p.value("zone", std::string{}), i);
    ++i;
  }
  std::ranges::stable_sort(programs, {}, [&](const ZoneProgramHandle& z) {
    auto it = rank.find(z.zone);
    return it == rank.end() ? i : it->second;
  });
}

// After the attach loop: the plan again, from the modes the ports
// actually run in, and the report of each port's mode.
//
// The plan before the attach could only guess where it was not told: a
// kernel without the feature query (before 6.3) says nothing about a
// driver until its native attach is refused, and a driver with native
// XDP may still refuse it (an MTU too large, say). Such a port is no
// target for a native redirect, so the native ports redirecting to it
// are moved to generic here, each with a microsecond off the port
// (f/xdp_modes.h says why it is the ingress port that has to change).
//
// The other way too: a port planned generic because a target took no
// redirect from native XDP then, and every target of which does now
// (a virtio_net port says so only once its own native program runs),
// is moved to native, the same microsecond off it. Promotions first,
// each making the plan smaller, until there are none; then the
// demotions of the plan that is left.
auto ReconcileXdpModes(ZoneBundleHandles& handles, bool features_known,
                       const std::set<int>& planned,
                       const std::set<int>& native_refused,
                       std::set<int>& native_refused_now) -> void {
  handles.xdp_features_known = features_known;
  std::vector<XdpZoneEdges> edges;
  std::map<int, int> prog_of;
  for (const auto& zp : handles.programs) {
    XdpZoneEdges z;
    z.zone = zp.zone;
    z.ifindexes = zp.ifindexes;
    z.redirects_to = zp.redirects_to;
    edges.push_back(std::move(z));
    for (int idx : zp.ifindexes) prog_of[idx] = zp.prog_fd;
  }
  std::map<int, XdpPortCaps> caps;
  std::map<int, XdpGenericReason> generic;
  // Each round promotes a port or ends, and a port is promoted at most
  // once (it then runs native, or its refusal keeps it generic).
  for (;;) {
    caps.clear();
    for (const auto& [idx, prog] : prog_of) {
      auto c = QueryXdpPortCaps(idx, features_known);
      // A port the plan made generic counts as native here, so that
      // the reason it is generic is found again and reported, or its
      // promotion is.
      c.native = c.runs_native || (planned.contains(idx) &&
                                   !native_refused_now.contains(idx));
      caps[idx] = c;
    }
    generic = PlanGenericPorts(edges, caps);
    const auto promote = XdpPortsToPromote(planned, generic, caps);
    if (promote.empty()) break;
    for (int idx : promote) {
      if (int err = PromoteToNative(idx, prog_of[idx]); err != 0) {
        native_refused_now.insert(idx);
        spdlog::warn("{}: the native attach failed ({}); it stays generic",
                     caps[idx].ifname, std::strerror(-err));
      } else {
        spdlog::info("{} ({}) now runs native XDP: every port it "
                     "redirects to takes frames from native XDP once "
                     "its own program runs",
                     caps[idx].ifname, caps[idx].driver);
      }
    }
  }
  for (const auto& [idx, why] : generic) {
    if (CurrentXdpModeFlag(idx) != XDP_FLAGS_DRV_MODE) continue;
    const std::string what = DescribeGenericReason(caps[idx], why);
    if (int err = DemoteToGeneric(idx, prog_of[idx]); err != 0) {
      spdlog::error("{}; but the generic attach failed ({}), so it stays "
                    "native and those frames are DROPPED",
                    what, std::strerror(-err));
    }
  }
  if (!features_known) {
    bool redirects = false;
    for (const auto& z : edges) redirects |= !z.redirects_to.empty();
    if (redirects) {
      spdlog::info(
          "this kernel does not report XDP features (before 6.3): a port "
          "is taken to accept redirected frames when its own native "
          "attach succeeded. A driver with native XDP and no "
          "ndo_xdp_xmit (ixgbevf, nicvf, nfp) is not detected, and frames "
          "redirected to it from a native port are dropped");
    }
  }
  handles.xdp_ports.clear();
  std::set<int> seen;
  for (const auto& zp : handles.programs) {
    for (int idx : zp.ifindexes) {
      if (!seen.insert(idx).second) continue;
      const auto& c = caps[idx];
      XdpPortReport r;
      r.ifindex = idx;
      r.ifname = c.ifname;
      r.driver = c.driver;
      r.zone = zp.zone;
      r.generic = CurrentXdpModeFlag(idx) == XDP_FLAGS_SKB_MODE;
      r.native_refused =
          native_refused_now.contains(idx) || native_refused.contains(idx);
      auto git = generic.find(idx);
      if (git != generic.end()) {
        r.reason = DescribeGenericReason(c, git->second);
        spdlog::warn("{}", r.reason);
      } else if (r.generic) {
        // Native was not to be had: the driver has none (its features
        // say so), or refused the attach.
        const bool no_basic =
            c.features_known && (c.features & kXdpActBasic) == 0;
        r.reason = DescribeNoNativeXdp(c, !no_basic && r.native_refused);
      }
      handles.xdp_ports.push_back(std::move(r));
    }
  }
}

// A zone that holds flows for f-l7: its tc ingress companion on every
// one of its ports, BEFORE its XDP program (f/l7_companion.h), so that
// no segment XDP passes up for it arrives at a port without one; on a
// reload it replaces the previous one in place. Any XDP mode: the
// hand-over is the XDP metadata, which generic XDP keeps and a native
// driver keeps or refuses, and where it refuses, the park answers
// without the companion (fwl/fwl/l7park.py). Nothing for a zone that
// holds no flows, or has no port on this host. The error is for
// `bail`.
auto AttachZoneCompanion(const BundleAttachPlan& plan,
                         const std::string& zone,
                         const std::filesystem::path& dir,
                         const std::string& pin_root,
                         const std::vector<int>& ifindexes,
                         const L7Companions* previous, L7Companions& now)
    -> std::optional<std::pair<BpfError, std::string>> {
  auto it = plan.l7_companions.find(zone);
  if (it == plan.l7_companions.end() || ifindexes.empty()) {
    return std::nullopt;
  }
  auto comp = LoadL7Companion((dir / it->second.object).string(), pin_root,
                              it->second.program);
  if (!comp) {
    return std::pair{BpfError::kLoadFailed,
                     std::format("zone '{}': {}", zone, comp.error())};
  }
  now.objs.push_back(comp->obj);
  if (auto failed = AttachL7Companion(KernelTcIngress(), ifindexes,
                                      comp->prog_fd, previous, now)) {
    return std::pair{BpfError::kAttachFailed,
                     std::format("zone '{}': {}", zone, *failed)};
  }
  spdlog::info("zone '{}': the Layer 7 tc companion is on {} interface(s)",
               zone, ifindexes.size());
  return std::nullopt;
}

// After a reload that succeeded: the previous bundle's companions off
// the ports the new one has none on (f/l7_companion.h).
auto RetireZoneCompanions(const ZoneBundleHandles& previous,
                          ZoneBundleHandles& now) -> void {
  std::set<int> covered;
  for (const auto& p : now.programs) {
    covered.insert(p.ifindexes.begin(), p.ifindexes.end());
  }
  RetireL7Companions(KernelTcIngress(), previous.l7_companions, covered,
                     now.l7_companions);
}

// The zone ports with their XDP modes into `fwl_l7_inject`, once the
// modes are settled: where a held flow the kernel forwards may have
// f-l7's frames enter as its own segments did, sealed where generic
// XDP would meet them again (f/l7_local.h).
auto WriteL7InjectPorts(const ZoneBundleHandles& handles) -> void {
  // The seal first, so no port is written generic while the guard
  // would have nothing to seal with.
  if (const auto err = EnsureInjectSeal(handles.l7_seal_fd,
                                        KernelInjectSealOps());
      !err.empty()) {
    spdlog::warn("Layer 7: the seal: {}; a held flow the kernel forwards "
                 "through a port running generic XDP is sent by the raw "
                 "socket", err);
  }
  if (const auto err = SyncInjectPorts(handles.l7_inject_fd,
                                       InjectPorts(handles.xdp_ports),
                                       KernelInjectPortOps());
      !err.empty()) {
    spdlog::warn("Layer 7: the zone ports' XDP modes: {}; a held flow "
                 "the kernel forwards is sent by the raw socket there",
                 err);
  }
}

}  // namespace

auto LoadZoneBundle(std::string_view bundle_dir,
                    std::string_view pin_root,
                    const ZoneBundleHandles* replace, bool l7_enabled)
    -> std::expected<ZoneBundleHandles, Error<BpfError>> {
  using nlohmann::json;
  std::filesystem::path dir(bundle_dir);

  auto geoip = ParseGeoipFile(bundle_dir);
  if (!geoip) {
    return std::unexpected(geoip.error());
  }
  std::set<std::string> geoip_done;

  // TABLES.md: a table's contents are a file on this appliance, read
  // here rather than compiled into the bundle. Both halves happen
  // BEFORE anything is opened, loaded, pinned or attached, and that
  // ordering is the whole design of this block.
  //
  // A feed that cannot be read must not look like a bundle that
  // cannot be loaded. `fd.service` restarts on failure and a
  // bundle-health guard counts attempts, so an NFS blip or a feeder
  // that has not written yet would otherwise spend a good policy's
  // remaining attempts and quarantine it. Failing here, before a
  // single bpf() call, means the attempt cost the box nothing: the
  // previously running policy is still attached, and the error says
  // kFeedUnavailable rather than kLoadFailed so a caller can tell
  // "this artifact will never work" from "this artifact could not
  // reach its data just now".
  auto table_specs = ParseTableSpecs(bundle_dir);
  if (!table_specs) {
    return std::unexpected(table_specs.error());
  }
  std::map<std::string, std::vector<TableRow>> table_entries;
  // The declaration per map. Not inferred from the first entry: a
  // writable table may load empty, and an empty vector has no first
  // entry to ask -- guessing v4 there would scan a v6 trie with an
  // 8-byte key buffer the kernel writes 20 bytes into.
  std::map<std::string, TableSpec> table_spec;
  for (const auto& spec : *table_specs) {
    if (!spec.referenced) {
      spdlog::info("table '{}' is declared but no rule matches "
                   "against it; nothing to fill", spec.name);
      continue;
    }
    if (spec.learned) {
      // Nothing to read and nothing to reconcile: the contents were
      // written by the datapath. Filling it from a file would be the
      // opposite of what it is for, and leaving it out of
      // `table_entries` is what stops the fed-table path touching it.
      spdlog::info("table '{}' ({}): written by rules, ttl {}s -- "
                   "no feed to load", spec.name, spec.map_name,
                   spec.ttl_s);
      continue;
    }
    auto entries = ReadTableRows(spec);
    if (!entries) {
      return std::unexpected(entries.error());
    }
    spdlog::info("table '{}' ({}, kind = {}{}): {} entries from {}{}",
                 spec.name, spec.map_name, TableKindName(spec),
                 spec.valued ? ", value = " + TableValueName(spec) : "",
                 entries->size(),
                 spec.source, spec.writable ? " (writable)" : "");
    table_entries[spec.map_name] = std::move(*entries);
    table_spec[spec.map_name] = spec;
  }
  std::set<std::string> table_done;

  std::ifstream mf(dir / "manifest.json");
  if (!mf) {
    return MakeError(BpfError::kLoadFailed,
        std::format("open {}/manifest.json failed", bundle_dir));
  }
  std::stringstream ss;
  ss << mf.rdbuf();
  json manifest;
  try {
    manifest = json::parse(ss.str());
  } catch (const std::exception& e) {
    return MakeError(BpfError::kLoadFailed,
        std::format("parse manifest.json: {}", e.what()));
  }

  // Before anything is opened: does this kernel have the instructions
  // these objects were assembled with?
  //
  // `fwl compile` builds for clang's default BPF ISA, which loads on
  // every kernel this project supports. A zone too large to assemble
  // inside LLVM's signed 16-bit branch offset is built with
  // `-mcpu=v4` instead, whose `gotol` the kernel gained in 6.6, and
  // the manifest records the floor. Without this check the failure is
  // a verifier rejection naming an opcode -- true, useless, and
  // indistinguishable from a policy the verifier disliked on its
  // merits.
  // `is_string()` rather than `value(...)`: every bundle built for the
  // default instruction set writes `"min_kernel": null`, and
  // nlohmann's `value()` THROWS on a present-but-null key rather than
  // returning the default. That threw out of the middle of a load, so
  // fd died by std::terminate with the bundle half-open -- no error
  // return, no journal line, and to the guard indistinguishable from a
  // board that stopped being scheduled.
  if (manifest.contains("min_kernel") &&
      manifest["min_kernel"].is_string()) {
    const auto floor = manifest["min_kernel"].get<std::string>();
    auto running = RunningKernelRelease();
    if (!KernelAtLeast(running, floor)) {
      return MakeError(BpfError::kLoadFailed,
          std::format(
              "bundle {} was compiled for BPF ISA {} and needs kernel "
              "{} or newer; this box runs {}. A zone in this policy is "
              "too large to assemble with the default instruction set. "
              "Recompile it on a box with a matching kernel, split the "
              "policy across zones, or express the bulk of it as a "
              "table rather than as rules.",
              bundle_dir,
              manifest["bpf_isa"].is_string()
                  ? manifest["bpf_isa"].get<std::string>()
                  : std::string{"a newer one"},
              floor,
              running.empty() ? "an unreadable version" : running));
    }
  }

  if (auto why = RefuseL7Bundle(manifest, l7_enabled)) {
    spdlog::error("bundle {} refused: {}", bundle_dir, *why);
    return MakeError(BpfError::kL7Off, *why);
  }

  // zone name -> resolved ifindexes (egress targets for redirect, and
  // ingress interfaces to attach each program to). Interface names are
  // kept too: the masquerade config needs the egress zone's address.
  //
  // Read through PlanFromManifest rather than off manifest["zones"]
  // directly. The array answers this question only for a unit that
  // declares zones; the simple `@xdp(eth0)` form leaves it empty and
  // names its interface in the program entry instead, and reading
  // just the array gave every such bundle zero interfaces to attach
  // to — reported as a successful load.
  auto plan = PlanFromManifest(manifest);
  if (!plan.zones_without_interfaces.empty()) {
    // Distinct from a NIC that is not present yet: the manifest names
    // no interface for this program at all, so there is nothing to
    // wait for and nothing to resolve. Refuse before opening a single
    // object — the bundle is malformed and no amount of loading will
    // make it enforce anything.
    return MakeError(BpfError::kLoadFailed,
        std::format("bundle {}: manifest names no interface for zone "
                    "program(s) [{}] — a zone program with no "
                    "interface can never be attached, so this bundle "
                    "cannot enforce anything",
                    bundle_dir, Join(plan.zones_without_interfaces)));
  }
  if (!plan.l7_companion_error.empty()) {
    return MakeError(BpfError::kLoadFailed,
        std::format("bundle {}: {}", bundle_dir,
                    plan.l7_companion_error));
  }
  std::map<std::string, std::vector<int>> zone_ifindexes;
  std::map<std::string, std::vector<std::string>> zone_ifnames;
  for (const auto& [zname, ifaces] : plan.zone_interfaces) {
    zone_ifindexes[zname] = ResolveZoneIfindexes(ifaces);
    zone_ifnames[zname] = ifaces;
  }

  // Pre-flight the outcome this whole function exists to produce: is
  // there a single interface on this host for any of the programs to
  // land on? Asked here, before a pin root is created or an object is
  // opened, because the answer does not depend on any of that and
  // because refusing early leaves the running policy — and bpffs —
  // untouched. The same condition is re-checked after the attach loop;
  // this one is not the guarantee, it is the early, specific message.
  std::vector<std::string> attachable;
  std::vector<std::string> wanted;
  size_t resolvable = 0;
  for (const auto& p : manifest.value("programs", json::array())) {
    if (p.value("object", json()).is_null()) {
      continue;
    }
    std::string zone = p.value("zone", std::string{});
    auto it = zone_ifindexes.find(zone);
    if (it == zone_ifindexes.end()) {
      continue;
    }
    attachable.push_back(zone);
    wanted.push_back(
        std::format("{} [{}]", zone, Join(zone_ifnames[zone])));
    resolvable += it->second.size();
  }
  if (!attachable.empty() && resolvable == 0) {
    return MakeError(BpfError::kAttachFailed,
        std::format("bundle {} names {} zone program(s) and not one of "
                    "their interfaces exists on this host, so it would "
                    "attach to ZERO interfaces and no packet would be "
                    "inspected. Wanted: {}. Refusing the load rather "
                    "than reporting a firewall that is not there — "
                    "check the interfaces the policy names against "
                    "`ip link`.",
                    bundle_dir, attachable.size(), Join(wanted)));
  }

  if (auto why = RefuseForeignXdp(attachable, zone_ifindexes, replace,
                                  pin_root)) {
    return MakeError(BpfError::kForeignXdp, *why);
  }

  // Common pin root so LIBBPF_PIN_BY_NAME maps (conntrack, fwl_nat,
  // the tallies) resolve to one kernel map across every zone object.
  // NOT the devmaps: a devmap cannot be reused from a pin at all (the
  // kernel forces BPF_F_RDONLY_PROG in dev_map_alloc and libbpf
  // compares that against the object's declared map_flags of 0), so
  // the compiler leaves them unpinned and each object gets its own —
  // populated below, per object, from the manifest. Fails without
  // privileges (bpffs is root-owned) — surface that as a load error
  // rather than an exception.
  std::string pin_root_str(pin_root);
  std::error_code ec;
  std::filesystem::create_directories(pin_root_str, ec);
  if (ec) {
    return MakeError(BpfError::kLoadFailed,
        std::format("create pin root {}: {}",
                    pin_root_str, ec.message()));
  }

  // Hot-reload swap targets: ifindex -> the currently attached
  // program from the bundle being replaced.
  std::map<int, int> old_prog_by_ifindex;
  if (replace != nullptr) {
    for (const auto& prev : replace->programs) {
      for (int idx : prev.ifindexes) {
        old_prog_by_ifindex[idx] = prev.prog_fd;
      }
    }
  }
  // Interfaces already flipped/attached to NEW programs, for rollback
  // when a later step fails: replaced ones swap back to the old
  // program (in the mode it ran in), freshly attached ones detach.
  std::vector<std::tuple<int, int, uint32_t>> flipped;
  std::vector<int> fresh_attached;

  // Which ports must run generic XDP for their redirects to arrive
  // (f/xdp_modes.h), asked before each zone's ports are attached so
  // that a port goes straight into the mode it stays in. The zones are
  // attached in XdpAttachOrder, a zone's redirect targets first.
  XdpAttachPlan xdp_plan;
  // Ports whose native attach this load saw refused.
  std::set<int> native_refused_now;
  // Ports this load has attached, and those it planned generic.
  std::set<int> attached_now;
  std::set<int> planned_generic;
  const std::vector<json> programs = ProgramsInAttachOrder(manifest);

  // Which zone pinned each map name, so a shape conflict on a later
  // object can name the zone to compare against, not just a path.
  std::map<std::string, std::string> pinned_by;

  // Whether this bundle names its masquerade sources at all.
  const bool manifest_states_masq = ManifestStatesMasquerade(bundle_dir);

  ZoneBundleHandles handles;
  handles.pin_root = pin_root_str;
  handles.ct_marks = manifest.value("ct_marks", 0) >= 1;
  // The policy text this bundle was compiled from, taken from the
  // manifest already parsed above rather than looked up later. It is
  // the other half of the drift answer: the digest of what was
  // compiled, against which a consumer weighs the digest of what is on
  // disk now.
  handles.policy_source = ParsePolicySource(manifest);
  if (manifest.contains("fwl_version") &&
      manifest["fwl_version"].is_string()) {
    handles.compiler_version = manifest["fwl_version"].get<std::string>();
  }
  // What fwd hands f-l7 with the maps (f/l7_host.h).
  if (manifest.contains("l7") && manifest["l7"].is_object()) {
    handles.l7_manifest = manifest["l7"];
  }
  // Every zone's id, for naming the zone of a drop event.
  if (manifest.contains("zone_ids") && manifest["zone_ids"].is_object()) {
    for (const auto& [name, id] : manifest["zone_ids"].items()) {
      if (id.is_number_unsigned()) {
        handles.zone_ids[name] = id.get<uint32_t>();
      }
    }
  }
  // The declarations, parsed once above, travel with the handles so the
  // runtime write path checks a request against the bundle that is in
  // the packet path and never re-reads a bundle directory.
  handles.tables = *table_specs;
  if (manifest.contains("table_aliases") &&
      manifest["table_aliases"].is_object()) {
    for (const auto& [alias, target] : manifest["table_aliases"].items()) {
      if (target.is_string()) {
        handles.table_aliases[alias] = target.get<std::string>();
      }
    }
  }
  auto bail = [&](BpfError code, std::string message)
      -> std::unexpected<Error<BpfError>> {
    for (const auto& [idx, old_fd, old_mode] : flipped) {
      // Back in the mode it ran in: this load may have moved it.
      const uint32_t now = CurrentXdpModeFlag(idx);
      if (now != 0 && old_mode != 0 && now != old_mode) {
        bpf_xdp_detach(idx, now, nullptr);
      }
      ReplaceXdp(idx, old_fd, -1, old_mode);
      RecordAttachedXdp(pin_root_str, idx, old_fd);
    }
    for (int idx : fresh_attached) {
      bpf_xdp_detach(idx, CurrentXdpModeFlag(idx), nullptr);
      ForgetAttachedXdp(pin_root_str, idx);
    }
    // The companions after the XDP programs, as at a stop: a tagged
    // segment then still finds one, or is dropped by the stack.
    RollbackL7Companions(
        KernelTcIngress(), handles.l7_companions,
        replace != nullptr ? &replace->l7_companions : nullptr);
    CloseZoneBundle(handles);
    return MakeError(code, std::move(message));
  };

  auto sync_object = [&](struct bpf_object* obj) {
    auto failed = SyncObjectMaps(obj, *geoip, geoip_done, table_entries,
                                 table_done, table_spec, *table_specs,
                                 handles);
    // The box's own addresses, as soon as an object of the bundle has
    // the maps and before any program of it is attached: `pkt.to_box`
    // reads them, and a rule like `allow if pkt.to_box and pkt.dst_port
    // == 22` would refuse the box's own SSH for as long as they were
    // empty. On a cold boot the maps are new and empty; across a reload
    // they are adopted pins that already hold the addresses, and this
    // touches nothing. A failure is said once, at the end of the load.
    if (!failed && (handles.l7_local4_fd >= 0 || handles.l7_local6_fd >= 0)) {
      (void)SyncLocalAddresses(handles.l7_local4_fd, handles.l7_local6_fd,
                               &handles.l7_local_written,
                               KernelLocalAddressOps());
    }
    return failed;
  };

  for (const auto& p : programs) {
    if (p.value("object", json()).is_null()) {
      // The bundle was emitted without a compiled object (clang
      // unavailable at compile time); nothing to load for this zone.
      spdlog::warn("zone '{}' has no compiled object; skipping",
                   p.value("zone", std::string{}));
      continue;
    }
    // `json::at` throws on a missing key, and this function returns
    // std::expected precisely so control paths do not. A manifest
    // entry with no zone is a malformed bundle, which is a refusal,
    // not an exception out of the middle of a load.
    std::string zone = p.value("zone", std::string{});
    if (zone.empty() || !zone_ifnames.contains(zone)) {
      return bail(BpfError::kLoadFailed,
          std::format("bundle {}: program entry names no zone this "
                      "manifest declares ({}) — it cannot be attached "
                      "to anything",
                      bundle_dir, p.dump()));
    }
    std::string obj_name = p.value("object", std::string{});
    std::string obj_path = (dir / obj_name).string();

    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    open_opts.pin_root_path = pin_root_str.c_str();
    struct bpf_object* obj =
        bpf_object__open_file(obj_path.c_str(), &open_opts);
    if (!obj) {
      return bail(BpfError::kLoadFailed,
          std::format("open {} failed", obj_path));
    }
    int err = bpf_object__load(obj);
    if (err) {
      // -EINVAL here is usually a pinned map this zone declares
      // differently from the zone that pinned it. Say which map and
      // which zones before the object goes away.
      std::string conflict =
          ExplainPinConflict(obj, pin_root_str, zone, pinned_by);
      bpf_object__close(obj);
      if (!conflict.empty()) {
        return bail(BpfError::kLoadFailed,
            std::format("load {} failed: {}", obj_path, conflict));
      }
      return bail(BpfError::kLoadFailed,
          std::format("load {} failed: {}", obj_path,
                      std::strerror(-err)));
    }
    handles.objs.push_back(obj);
    RecordPinnedMaps(obj, pin_root_str, zone, pinned_by);

    // v0.4 § 6.6: `fwl_prog` for a single-program zone, or the wired
    // `fwl_stage_0` entry of a split tail-call pipeline.
    struct bpf_program* prog = ResolveZoneEntryProgram(obj, zone);
    if (!prog) {
      return bail(BpfError::kLoadFailed,
          std::format("no fwl_prog / fwl_stage_0 entry in {}",
                      obj_path));
    }

    ZoneProgramHandle zh;
    zh.zone = zone;
    zh.prog_fd = bpf_program__fd(prog);
    zh.masquerades = p.value("masquerades", false);
    for (const auto& d : p.value("redirects_to", json::array())) {
      zh.redirects_to.push_back(d.get<std::string>());
    }
    // The zone's interface names (for `show zones`); some may not be
    // present on the host yet. From the same plan the attach uses, so
    // what the operator is shown and what the loader acts on cannot
    // disagree — the simple `@xdp(eth0)` form used to render an empty
    // interface list here for the same reason it attached to nothing.
    zh.interfaces = zone_ifnames[zone];

    // The zone's own named counters. Both halves are taken here, in
    // one place, from one bundle: the descriptor out of the object
    // that was just loaded, and the name->slot table out of the
    // generated C that object was compiled from. A consumer that
    // re-derived either half later would be pairing a name from one
    // policy with a value from another — which is the failure that
    // made the whole v0.1 counter surface print plausible numbers
    // against the wrong rules.
    //
    // A policy with no `count` statement declares no map and emits no
    // table: -1 and an empty (but READ) table, which the reader
    // reports as "declares no counters" rather than as a failure.
    zh.counters_fd = FindMap(obj, ("fwl_counters_" + zone).c_str());
    // The zone's verdict counters, where it says `stats = on`.
    zh.verdicts_fd = FindMap(obj, ("fwl_verdicts_" + zone).c_str());
    if (p.contains("drop_events") &&
        p["drop_events"].is_number_unsigned()) {
      zh.drop_events = p["drop_events"].get<uint32_t>();
    }
    zh.counters = ReadCounterTable(
        dir / p.value("source", zone + ".bpf.c"));

    // This zone's rules, from the manifest entry `p` that named the
    // object two statements up — the same parse, the same call, the
    // same bundle. Nothing reads the bundle directory again to answer
    // "what rules is this box running": a reload between the load and
    // the answer would otherwise hand an operator one policy's rules
    // beside another policy's program, and the two are indistinguish-
    // able on the screen. A bundle compiled before this metadata
    // existed yields kNotEmitted — "cannot say", never "no rules".
    zh.rules = ParseRuleTable(p, zone);

    // The maps every object of the bundle shares, and its tables.
    if (auto failed = sync_object(obj)) {
      return bail(BpfError::kMapUpdateFailed, *failed);
    }

    // Drop events of an XDP zone: the ring and tally every recording
    // object shares, pinned by name, held by whichever declares them
    // first -- a zone's object here, or an endpoints zone's.
    if (handles.drop_events_fd < 0) {
      handles.drop_events_fd = FindMap(obj, "fwl_drop_events");
    }
    if (handles.drop_stats_fd < 0) {
      handles.drop_stats_fd = FindMap(obj, "fwl_drop_stats");
    }
    // Capture the shared NAT reply-mapping fd; `show nat` reads the
    // live translations out of it, and NatMgr sweeps it.
    if (handles.nat_fd < 0) {
      int nf = FindMap(obj, "fwl_nat");
      if (nf >= 0) handles.nat_fd = nf;
    }

    // ...and the datapath's own tally of what happened to it. A
    // refusal counted here is a packet the program DROPPED rather than
    // translate into a mapping it could not claim; without the fd the
    // daemon cannot report it, and an unreportable failure is the
    // exact shape of every defect l11_01/l11_02 found.
    if (handles.nat_stats_fd < 0) {
      int ns = FindMap(obj, "fwl_nat_stats");
      if (ns >= 0) handles.nat_stats_fd = ns;
    }

    // And the routing tally, for the same reason one slot up: whether
    // a redirect re-addressed the frame to a next hop or handed it on
    // with the MAC it arrived with is not observable from the wire by
    // anything that captures promiscuously. This map is the only place
    // the difference is written down.
    if (handles.route_stats_fd < 0) {
      int rs = FindMap(obj, "fwl_route_stats");
      if (rs >= 0) handles.route_stats_fd = rs;
    }

    // ...and the queue of next hops that tally could not name. The
    // counter says a forward was lost; only this says WHICH address the
    // box needed a MAC for, and it is the one thing a masquerading box
    // cannot work out for itself once the packet is gone. `fd` drains
    // it and asks the kernel to resolve what is in it (neigh_mgr.cc).
    // Absent on a bundle compiled before the map existed, which is a
    // reported state and not a load failure — such a box behaves as it
    // did before, healing only by luck.
    if (handles.neigh_wanted_fd < 0) {
      int nw = FindMap(obj, "fwl_neigh_wanted");
      if (nw >= 0) handles.neigh_wanted_fd = nw;
    }

    // masquerade (v0.4 § NAT): the program translates sources to "the
    // WAN interface address" — the first IPv4 on the redirect
    // destination zone. THIS zone's redirect destination, into THIS
    // zone's own map.
    //
    // The map is per zone because the address is. `masquerade` means
    // "translate to the address of the zone this one redirects to",
    // and nothing makes two masquerading zones redirect to the same
    // place: `deploy/firstboot` writes `masquerade` + `redirect to
    // <uplink>` for every non-uplink zone, and a box with two uplinks
    // names two. While the map was pinned under the bundle-global name
    // `fwl_nat_cfg` this loop wrote one kernel slot once per
    // masquerading zone, so the last zone loaded decided what every
    // masquerading program in the bundle translated to — measured on
    // the rig as `zone 'ina' masquerade address 10.99.210.2` followed
    // by `zone 'inb' masquerade address 10.99.31.1`, after which
    // neither zone forwarded.
    //
    // The map's PRESENCE is still not the signal. Every object in a
    // NAT bundle embeds one, because the NAT helper block is emitted
    // whole into any object that carries NAT at all, so seeding from
    // presence alone also seeded from the WAN program — whose redirect
    // destination is the LAN. The manifest's per-program `masquerades`
    // flag is the compiler's answer to "which zone is a masquerade
    // source", and it is the only thing consulted here — unless the
    // bundle predates the flag, in which case it answers nothing and
    // the old presence rule is the lesser wrong (see
    // ManifestStatesMasquerade).
    //
    // The name is looked up per zone FIRST and falls back to the old
    // bundle-global one, for the same reason and with the same rule: a
    // bundle staged by an older `fwl` still has to masquerade after an
    // `fd` upgrade. On such a bundle every zone resolves one map, so
    // the overwrite is still there — and is named below rather than
    // left to be found on the wire.
    const auto nat_cfg_names = NatCfgMapNames(zone);
    int nat_cfg_fd = FindMap(obj, nat_cfg_names[0].c_str());
    if (nat_cfg_fd < 0) {
      nat_cfg_fd = FindMap(obj, nat_cfg_names[1].c_str());
      if (nat_cfg_fd >= 0) {
        handles.legacy_nat_cfg = true;
      }
    }
    zh.nat_cfg_fd = nat_cfg_fd;
    if (nat_cfg_fd >= 0 && (zh.masquerades || !manifest_states_masq)) {
      uint32_t masq_addr = 0;
      std::string masq_zone;
      for (const auto& dest : zh.redirects_to) {
        auto dest_it = zone_ifnames.find(dest);
        if (dest_it == zone_ifnames.end()) {
          continue;
        }
        // Remembered whether or not one of them has an address now:
        // the refresh asks them again, in this order.
        zh.masq_interfaces.insert(zh.masq_interfaces.end(),
                                  dest_it->second.begin(),
                                  dest_it->second.end());
        if (masq_addr != 0) continue;
        masq_addr = FirstZoneIpv4(dest_it->second);
        if (masq_addr != 0) masq_zone = dest;
      }
      if (masq_addr != 0) {
        uint32_t key = 0;
        FwlNatCfg cfg{masq_addr};
        bpf_map_update_elem(nat_cfg_fd, &key, &cfg, BPF_ANY);
        zh.masq_addr = masq_addr;
        char buf[INET_ADDRSTRLEN] = {};
        inet_ntop(AF_INET, &masq_addr, buf, sizeof(buf));
        spdlog::info("zone '{}' masquerade address {} (zone '{}')",
                     zone, buf, masq_zone);
        // On a pre-split bundle every zone's write lands on the same
        // slot, so a second masquerading zone that resolves a
        // DIFFERENT address has just silently taken the first one's
        // traffic with it. Nothing here can fix that — the map has one
        // slot — so say it, name both zones, and say what does.
        if (handles.legacy_nat_cfg) {
          for (const auto& prev : handles.programs) {
            if (prev.masq_addr != 0 && prev.masq_addr != masq_addr) {
              char pbuf[INET_ADDRSTRLEN] = {};
              inet_ntop(AF_INET, &prev.masq_addr, pbuf, sizeof(pbuf));
              spdlog::error(
                  "bundle {} predates the per-zone masquerade address "
                  "and carries one bundle-wide slot: zone '{}' just "
                  "overwrote zone '{}'s address {} with {}, so BOTH "
                  "zones now translate to {}. Recompile the policy "
                  "with this version of fwl",
                  bundle_dir, zone, prev.zone, pbuf, buf, buf);
              break;
            }
          }
        }
      } else {
        spdlog::warn(
            "zone '{}' uses masquerade but no redirect-destination "
            "zone interface carries an IPv4 address yet; masquerade "
            "rules will not translate until one does (an uplink "
            "waiting for its DHCP lease is read again every second)",
            zone);
      }
    }

    // Populate each redirect destination's devmap with that zone's
    // egress ifindexes (key i -> ifindex of the i-th interface).
    //
    // THIS object's copy, and that is the whole reason devmaps are not
    // pinned. Two inside zones redirecting to one uplink both declare
    // `fwl_devmap_<uplink>`; under a bundle-global pin the second one
    // failed to load ("parameter mismatch", map_flags 0 vs 128 — the
    // kernel forces BPF_F_RDONLY_PROG in dev_map_alloc and libbpf's
    // reuse check compares it), which is every gateway with more than
    // one inside zone. This loop already fills each object separately,
    // so the copies agree without ever being one map.
    for (const auto& dest : p.value("redirects_to", json::array())) {
      std::string dest_zone = dest.get<std::string>();
      // A destination the plan does not know is a manifest naming a
      // zone it did not declare. `zone_ifindexes[dest]` would default-
      // construct an empty vector and fill the devmap with nothing —
      // the same `operator[]` mechanism that made the attach loop run
      // zero times, and with the same silence: every redirected frame
      // is dropped and the load still says ok.
      auto dest_it = zone_ifindexes.find(dest_zone);
      if (dest_it == zone_ifindexes.end()) {
        return bail(BpfError::kLoadFailed,
            std::format("zone '{}' redirects to '{}', which the "
                        "manifest never declares — every frame "
                        "redirected there would be dropped",
                        zone, dest_zone));
      }
      std::string map_name = "fwl_devmap_" + dest_zone;
      int map_fd = FindMap(obj, map_name.c_str());
      if (map_fd < 0) {
        // The compiler said this zone redirects there; the object it
        // compiled has no devmap for it. Contract disagreement, and a
        // bare `continue` made it a silent drop.
        spdlog::warn("zone '{}' redirects to '{}' but its object has "
                     "no '{}'; redirected frames will be DROPPED",
                     zone, dest_zone, map_name);
        continue;
      }
      // Slots 0..n-1, the zone's interfaces in declared order. The
      // datapath finds a route's egress by matching ifindexes across
      // every slot, so a write that fails is an interface no routed
      // frame can leave through — and the return code used to be
      // ignored, which made that silent.
      const auto& targets = dest_it->second;
      auto failed = FillDevmap(targets, [&](uint32_t slot, uint32_t ifindex) {
        return bpf_map_update_elem(map_fd, &slot, &ifindex, BPF_ANY);
      });
      if (failed) {
        return bail(BpfError::kLoadFailed,
            std::format("zone '{}' redirects to '{}': writing ifindex {} "
                        "to slot {} of '{}' failed ({}); no frame could "
                        "leave through that interface",
                        zone, dest_zone, failed->ifindex, failed->slot,
                        map_name, std::strerror(failed->error)));
      }
      if (targets.empty()) {
        // Same shape as the attach count: the map exists, so the load
        // proceeds, but `redirect to <dest>` finds slot 0 of the
        // devmap empty and the frame is dropped. "0 ifaces" at info,
        // next to a successful load, is not something anybody reads.
        spdlog::warn(
            "zone '{}' redirects to '{}' but that zone has no "
            "interface on this host ([{}]); every redirected frame "
            "will be DROPPED",
            zone, dest_zone, Join(zone_ifnames.at(dest_zone)));
      } else {
        spdlog::info("zone '{}' devmap -> '{}' ({} ifaces)", zone,
                     dest_zone, targets.size());
      }
    }

    // A zone that holds flows for f-l7: its tc companion first.
    if (auto failed = AttachZoneCompanion(
            plan, zone, dir, pin_root_str, zone_ifindexes[zone],
            replace != nullptr ? &replace->l7_companions : nullptr,
            handles.l7_companions)) {
      return bail(failed->first, failed->second);
    }

    // Attach the program to every interface in its own zone. On a
    // hot reload the interface already runs the previous bundle's
    // program: swap atomically (no detach, no NIC reset, no
    // policy-off window).
    xdp_plan = PlanXdpAttach(manifest, zone_ifindexes, replace,
                             attached_now, native_refused_now);
    for (int ifindex : zone_ifindexes[zone]) {
      const bool gen = xdp_plan.WantGeneric(ifindex);
      if (xdp_plan.generic.contains(ifindex)) {
        planned_generic.insert(ifindex);
      }
      attached_now.insert(ifindex);
      // The mode the port runs in now, before this load touches it.
      const uint32_t cur_mode = CurrentXdpModeFlag(ifindex);
      auto old_it = old_prog_by_ifindex.find(ifindex);
      if (old_it != old_prog_by_ifindex.end()) {
        // Recorded BEFORE the swap is attempted, not after it
        // succeeds: the fallback below detaches this interface, so a
        // failure between the detach and the re-attach leaves it bare.
        // Rolling back an interface that was never touched re-attaches
        // the program already on it, which the kernel rejects and the
        // rollback ignores; leaving one bare is a hole in the firewall.
        flipped.emplace_back(ifindex, old_it->second, cur_mode);
        // In the mode the port should run in. A port that must change
        // mode cannot be swapped atomically (the kernel never holds a
        // native and a generic program on one port), and takes the
        // fallback below.
        auto r = ReplaceXdp(ifindex, zh.prog_fd, old_it->second,
                            gen ? XDP_FLAGS_SKB_MODE : 0);
        if (!r) {
          // No atomic replace on this interface. Rather than fail the
          // reload, detach and re-attach this one interface: a gap of
          // microseconds on it alone, against a policy that does not
          // land at all.
          bool generic = false;
          bpf_xdp_detach(ifindex, cur_mode, nullptr);
          int aerr = AttachXdpFallback(ifindex, zh.prog_fd, &generic, 0,
                                       gen);
          if (aerr) {
            return bail(BpfError::kAttachFailed,
                std::format("swap zone '{}' on ifindex {} failed: {}",
                            zone, ifindex, r.error().message));
          }
          if (generic && !gen) native_refused_now.insert(ifindex);
          spdlog::warn(
              "zone '{}' ifindex {}: atomic XDP replace unavailable, "
              "re-attached ({} mode)",
              zone, ifindex, generic ? "generic" : "native");
        }
      } else {
        // Native (driver) XDP where the NIC has it, generic (SKB)
        // where it does not — the RTL8125 (`r8169`) has no native XDP
        // at all and rejects the attach outright, so without the
        // fallback fd cannot run on that hardware.
        //
        // What is already there decides how. Nothing: attach with
        // UPDATE_IF_NOEXIST. Our own program, left by an fd that died
        // or restarted (an XDP attachment outlives its process):
        // replace it, which is the restart working. Anyone else's:
        // refuse and name it. Without this check a cold start on a
        // Kubernetes node silently evicted the CNI's program.
        const IncumbentXdp inc = QueryIncumbentXdp(ifindex, pin_root_str);
        if (inc.pinned_by_fd) {
          spdlog::info("zone '{}' ifindex {}: adopting program id {} that "
                       "the previous fd attached and pinned",
                       zone, ifindex, inc.id);
        }
        if (inc.id != 0 && !IsFwlXdpProgramName(inc.name)) {
          return bail(BpfError::kAttachFailed,
                      ForeignXdpRefusal(zone, ifindex, inc));
        }
        const __u32 extra =
            inc.id == 0 ? XDP_FLAGS_UPDATE_IF_NOEXIST : 0;
        // Our own program, adopted in the other mode than this load
        // wants first: it comes off before the attach, which the kernel
        // would otherwise refuse (one mode per port at a time).
        if (inc.id != 0 &&
            cur_mode != (gen ? XDP_FLAGS_SKB_MODE : XDP_FLAGS_DRV_MODE)) {
          bpf_xdp_detach(ifindex, cur_mode, nullptr);
        }
        bool generic = false;
        int aerr =
            AttachXdpFallback(ifindex, zh.prog_fd, &generic, extra, gen);
        if (aerr) {
          return bail(BpfError::kAttachFailed,
              std::format("attach zone '{}' to ifindex {} "
                          "failed: {}",
                          zone, ifindex, std::strerror(-aerr)));
        }
        if (generic && !gen) {
          native_refused_now.insert(ifindex);
          spdlog::warn("zone '{}' ifindex {}: native XDP unavailable, "
                       "attached in generic (SKB) mode", zone, ifindex);
        }
        fresh_attached.push_back(ifindex);
      }
      // Pinned as what fd attached here, for the fd after this one.
      RecordAttachedXdp(pin_root_str, ifindex, zh.prog_fd);
      zh.ifindexes.push_back(ifindex);
    }
    if (zh.ifindexes.empty()) {
      // Every interface this zone names is absent from the host. The
      // zone's policy is not enforced, and saying so at info level
      // beside a line that reads "loaded" is how the whole bundle
      // being off went unnoticed. Not fatal on its own — a zone whose
      // NIC has not appeared receives no packets either — but the
      // bundle-level check below refuses the load when this is true
      // of every zone.
      spdlog::warn("zone '{}' ({}) attached to NO interface: none of "
                   "[{}] is present on this host; this zone's policy "
                   "is NOT enforced",
                   zone, obj_name, Join(zh.interfaces));
    } else {
      spdlog::info("loaded zone '{}' ({}) on {} interface(s)", zone,
                   obj_name, zh.ifindexes.size());
      WarnRejectOnVeth(zh);
    }
    handles.programs.push_back(std::move(zh));
  }
  // Back in the manifest's order, which `show zones` and the status
  // keep.
  RestoreManifestOrder(manifest, handles.programs);

  if (attached_now.empty()) {
    xdp_plan = PlanXdpAttach(manifest, zone_ifindexes, replace,
                             attached_now, native_refused_now);
  }
  ReconcileXdpModes(handles, xdp_plan.features_known, planned_generic,
                    xdp_plan.native_refused, native_refused_now);

  if (auto failed = LoadEndpointPrograms(manifest, dir, bundle_dir,
                                         pin_root_str, pinned_by, handles,
                                         sync_object)) {
    return bail(failed->first, failed->second);
  }
  if (auto failed = LoadSocketPrograms(manifest, dir, bundle_dir,
                                       pin_root_str, pinned_by, handles,
                                       sync_object)) {
    return bail(failed->first, failed->second);
  }
  if (auto failed = LoadAccelPrograms(manifest, dir, bundle_dir,
                                      pin_root_str, pinned_by, handles,
                                      sync_object)) {
    return bail(failed->first, failed->second);
  }

  // A manifest that lists programs but yields none loadable is not a
  // successful load — it is an unusable bundle, and treating it as
  // success is catastrophic. On reload, ApplyBundle detaches every
  // interface the previous bundle held that the new one does not
  // cover; an empty program set covers nothing, so the entire
  // firewall silently disappears while the journal logs "ok" and
  // systemd still reports the unit healthy. The `current` symlink is
  // then advanced to the broken bundle, so the next boot comes up
  // with no policy either. Verified on hardware before this check
  // existed (tests/system/hw/l8_01_objectless_bundle.sh: XDP
  // attachment went 1 -> 0 with fd active).
  //
  // Failing here keeps the old bundle attached on the reload path
  // (ApplyBundle propagates the error before touching anything) and
  // makes the cold-boot path exit loudly instead of coming up naked.
  // The common cause is compiling a bundle on a host without clang,
  // which emits `"object": null` for every zone.
  // An endpoints-only bundle -- the shape of a Kubernetes node's
  // policy, whose pods' veths are its only hooks -- names no @xdp block
  // at all and is armed by its endpoint programs. That is a manifest
  // with an EMPTY program list and loaded tc programs, which is a
  // different thing from a manifest that lists XDP programs and yields
  // none: the rule above still holds for the second.
  const bool endpoints_only =
      manifest.value("programs", json::array()).empty() &&
      !handles.endpoint_programs.empty();
  if (handles.programs.empty() && !endpoints_only) {
    return bail(BpfError::kLoadFailed,
        std::format("bundle {} has no loadable zone programs "
                    "(every manifest entry lacks a compiled "
                    "object) — refusing to apply it",
                    bundle_dir));
  }

  // Loading is not attaching, and the count of the first is not
  // evidence about the second. A bundle can produce a full set of
  // ZoneProgramHandles — each with a verified object, a resolved
  // entry program and a real prog_fd — and still be attached to
  // nothing, in which case not one packet on this box is inspected.
  // That state used to be reported as success, at info level, under a
  // line reading "1 zone program(s)": a true sentence about the
  // program list that said nothing about attachment, which is the
  // only thing that decides whether the firewall is up.
  //
  // The rule is therefore about the outcome and not about any of the
  // reasons: whatever the manifest said, whatever the host is missing,
  // a bundle attached to zero interfaces is a failed load. Stating it
  // that way closes every way of arriving there at once, including
  // ones no manifest has produced yet.
  //
  // On reload this keeps the running policy attached (ApplyBundle
  // propagates the error before it touches anything); on cold boot fd
  // exits loudly instead of coming up naked and green.
  size_t attached = 0;
  std::vector<std::string> bare;
  for (const auto& p : handles.programs) {
    attached += p.ifindexes.size();
    bare.push_back(std::format("{} [{}]", p.zone, Join(p.interfaces)));
  }
  if (attached == 0 && !endpoints_only) {
    return bail(BpfError::kAttachFailed,
        std::format("bundle {} loaded {} zone program(s) but attached "
                    "to ZERO interfaces — the firewall would be "
                    "completely off while reporting success. Wanted: "
                    "{}. Check that the interfaces the policy names "
                    "exist on this host (`ip link`).",
                    bundle_dir, handles.programs.size(), Join(bare)));
  }

  // The second attach point (v0.4 § 6.9), through the same machinery
  // and the same rollback as the first — deliberately, because a second
  // lifecycle of its own is where this project's silent defects have
  // come from. It goes on exactly the interfaces the datapath just
  // attached to: those are the ports on which a reply to a flow this
  // box originated would be judged, so those are the ports whose egress
  // has to be tracked.
  //
  // Failing the whole load when it cannot attach is the deliberate
  // trade. A box that filters correctly and cannot resolve a name is
  // not a working appliance, and the alternative — carry on and log —
  // is precisely "report success having attached to nothing".
  if (endpoints_only && BundleDeclaresEgressTracker(bundle_dir)) {
    // The tracker goes on the ports the XDP datapath is on, to give a
    // flow this box originates a conntrack entry before its reply comes
    // back through XDP. An endpoints-only bundle has no such port, and
    // no reply of the node's own flows meets an f program there; every
    // flow a pod is part of gets its entry from the `allow` that admits
    // it in the pod's own tc program. Nothing to attach, and not a
    // failure.
    spdlog::info("bundle {}: endpoints only, so the egress tracker has no "
                 "port to go on; the pods' own programs track their flows",
                 bundle_dir);
  } else if (BundleDeclaresEgressTracker(bundle_dir)) {
    std::vector<EgressTarget> targets;
    // Deduplicated: there is one egress chain per interface whatever
    // the zone list says, so an interface named by two zone programs
    // must not be attached to twice — that would put the same ifindex
    // in `created_qdisc` twice and report a port count nobody can
    // reconcile with `ip link`.
    std::set<int> seen_ifindex;
    for (const auto& p : handles.programs) {
      for (int idx : p.ifindexes) {
        if (!seen_ifindex.insert(idx).second) {
          continue;
        }
        char nm[IF_NAMESIZE] = {};
        if_indextoname(static_cast<unsigned int>(idx), nm);
        targets.push_back(EgressTarget{idx, nm});
      }
    }
    auto tracker = AttachEgressTracker(
        bundle_dir, pin_root, targets,
        replace != nullptr ? &replace->egress : nullptr);
    if (!tracker) {
      return bail(tracker.error().code, tracker.error().message);
    }
    handles.egress = *tracker;
  } else {
    // This bundle wants NO tracker — either its policy asks no
    // conntrack question, or it predates the hook. Either way an egress
    // filter left on these interfaces by the bundle being replaced (or
    // by a previous incarnation of this daemon that was killed) is now
    // a tracker with no bundle behind it: still attached, still writing
    // conntrack entries, and nothing left that will ever detach it —
    // CloseZoneBundle deliberately detaches nothing, and ApplyBundle
    // only touches interfaces the new bundle stops covering. That is
    // the l8_05 shape, one hook over, so it is closed here rather than
    // described.
    for (const auto& p : handles.programs) {
      for (int idx : p.ifindexes) {
        if (EgressFilterPresent(idx)) {
          spdlog::info(
              "removing the egress conntrack tracker from ifindex {}: "
              "this bundle declares none", idx);
          DetachEgressOn(idx);
        }
      }
    }
    // The upgrade case is a THIRD state and has to be said out loud
    // once: an `fd` running a bundle staged by an older `fwl` looks
    // identical to a correctly-tracking box from every counter and
    // every status line. What cannot be said from an old manifest is
    // whether that policy reads conntrack STATE — a masquerade-only
    // policy carries the map without ever asking — so the warning says
    // what is actually known and no more.
    if (!ManifestHasEgressField(bundle_dir)) {
      spdlog::warn(
          "bundle {} was compiled before egress conntrack tracking "
          "existed. If its policy reads conntrack(pkt).state, then "
          "flows this box ORIGINATES (DNS forwarding, NTP, updates) "
          "create no entry, their replies read NEW, and a default-drop "
          "policy will drop them. Recompiling the policy answers it "
          "either way.",
          bundle_dir);
    }
  }

  // The previous bundle's companions off the ports this one has none
  // on: last, once nothing can fail and roll the load back.
  if (replace != nullptr) {
    RetireZoneCompanions(*replace, handles);
  }
  // The box's own addresses, which the park holds no flow to, before
  // the first packet of this bundle meets it; fwd's loop keeps them.
  if (const auto s = SyncLocalAddresses(
          handles.l7_local4_fd, handles.l7_local6_fd,
          &handles.l7_local_written, KernelLocalAddressOps());
      !s.ok) {
    spdlog::warn("Layer 7: the box's own addresses: {}; a connection to "
                 "the box may be held for f-l7 until they are written",
                 s.error);
  }
  // The zone ports with their XDP modes, now that the modes are
  // settled.
  WriteL7InjectPorts(handles);
  return handles;
}

auto IsMultiZoneBundle(std::string_view bundle_dir) -> bool {
  using nlohmann::json;
  std::filesystem::path dir(bundle_dir);
  std::ifstream mf(dir / "manifest.json");
  if (!mf) {
    return false;
  }
  std::stringstream ss;
  ss << mf.rdbuf();
  json manifest;
  try {
    manifest = json::parse(ss.str());
  } catch (const std::exception&) {
    return false;
  }
  // A v0.4 bundle carries a non-empty "programs" array (one entry
  // per @xdp block); the legacy single-program manifest has none.
  // "zones" stays empty when the source declares no named zones, so
  // it must not gate the routing signal for the cold-boot and
  // hot-reload paths. An endpoints-only bundle (IV-A4) has no @xdp
  // block and lists its tc programs under "endpoints" instead.
  if (!manifest.value("programs", json::array()).empty()) return true;
  const auto em = manifest.value("endpoints", json());
  return em.is_object() &&
         !em.value("programs", json::array()).empty();
}

auto DetachZoneBundle(const ZoneBundleHandles& handles) -> void {
  // Both attach points, in one call. `EngineStop` walks the bundle and
  // not the boot-time interface list precisely because a stale list
  // left XDP programs running with no daemon behind them (l8_05); an
  // egress filter left behind the same way would keep writing conntrack
  // entries that nothing ages.
  DetachEgressTracker(handles.egress);
  // In the mode each program runs in, and the record kept until the
  // kernel confirms the port is bare (f/xdp_ownership.h). A detach with
  // no mode flag reached only the native slot, returned success with a
  // generic program still on the port, and the record went: the next
  // start found a program it could not name and refused the port.
  std::vector<int> bare;
  for (const auto& prog : handles.programs) {
    const uint32_t our_id = ProgramIdOf(prog.prog_fd);
    for (int ifindex : prog.ifindexes) {
      const auto r =
          DetachOwnXdp(KernelXdpPorts(), ifindex, our_id, prog.prog_fd);
      if (r.outcome != XdpDetachOutcome::kFailed) bare.push_back(ifindex);
      if (r.outcome == XdpDetachOutcome::kFailed) {
        spdlog::error(
            "zone '{}' could not be detached from ifindex {}: {}. The "
            "program stays on the port with no fd behind it; its record "
            "{} is kept, so the next fd adopts it",
            prog.zone, ifindex, r.detail,
            AttachedXdpPin(handles.pin_root, ifindex));
      } else if (r.outcome == XdpDetachOutcome::kNotOurs) {
        spdlog::warn("zone '{}' on ifindex {}: {}; left as it is",
                     prog.zone, ifindex, r.detail);
      }
      if (MayForgetAttachedXdp(r.outcome)) {
        ForgetAttachedXdp(handles.pin_root, ifindex);
      }
    }
  }
  // A port with no XDP of ours is no port the link guard may turn
  // f-l7's frames into: the map is pinned and the guard outlives fwd.
  if (const auto err = ForgetInjectPorts(handles.l7_inject_fd, bare,
                                         KernelInjectPortOps());
      !err.empty()) {
    spdlog::warn("Layer 7: the zone ports' XDP modes: {}", err);
  }
  // After the XDP programs: nothing is passed up to them any more.
  DetachL7Companions(KernelTcIngress(), handles.l7_companions);
}

}  // namespace f
