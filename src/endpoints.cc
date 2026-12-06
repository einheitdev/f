/// @file endpoints.cc
/// @brief Endpoints attached at runtime (IV-A4); see f/endpoints.h.

#include "f/endpoints.h"
#include "f/observe.h"
#include "f/verdicts.h"

#include <arpa/inet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <limits>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <bpf/bpf.h>
#include <linux/ethtool.h>
#include <linux/if_link.h>
#include <linux/netdev.h>
#include <linux/sockios.h>
#include <bpf/libbpf.h>
#include <spdlog/spdlog.h>

namespace f {

namespace {

using nlohmann::json;

// The clsact filter slot endpoint programs use. Distinct from the
// egress tracker's handle 1 / priority 1 (tc_egress.cc), so the two can
// never replace each other on an interface that somehow carries both.
constexpr uint32_t kEndpointHandle = 0xf1;
constexpr uint32_t kEndpointPriority = 0xf1;

constexpr TcHook kHooks[] = {TcHook::kIngress, TcHook::kEgress};

auto TcxAttachType(TcHook hook) -> enum bpf_attach_type {
  return hook == TcHook::kIngress ? BPF_TCX_INGRESS : BPF_TCX_EGRESS;
}

auto ClsactHook(int ifindex, TcHook hook) -> struct bpf_tc_hook {
  struct bpf_tc_hook h = {};
  h.sz = sizeof(h);
  h.ifindex = ifindex;
  h.attach_point = hook == TcHook::kIngress ? BPF_TC_INGRESS : BPF_TC_EGRESS;
  return h;
}

/// The kernel name of program `id`, or empty.
auto ProgName(uint32_t id) -> std::string {
  int fd = bpf_prog_get_fd_by_id(id);
  if (fd < 0) return {};
  struct bpf_prog_info info = {};
  uint32_t len = sizeof(info);
  std::string name;
  if (bpf_prog_get_info_by_fd(fd, &info, &len) == 0) name = info.name;
  close(fd);
  return name;
}

/// tcx, attached without a link so the attachment outlives the process
/// the way an XDP attachment does.
class TcxKernel final : public TcKernel {
 public:
  auto Mode() const -> TcMode override { return TcMode::kTcx; }
  auto Prepare([[maybe_unused]] int ifindex, bool* created) -> int override {
    if (created != nullptr) *created = false;
    return 0;
  }
  auto Release([[maybe_unused]] int ifindex) -> void override {}
  auto Query(int ifindex, TcHook hook)
      -> std::expected<TcHookState, int> override {
    uint32_t ids[64] = {};
    LIBBPF_OPTS(bpf_prog_query_opts, q);
    q.prog_ids = ids;
    q.count = 64;
    int err = bpf_prog_query_opts(ifindex, TcxAttachType(hook), &q);
    if (err) return std::unexpected(err);
    TcHookState st;
    st.revision = q.revision;
    for (uint32_t i = 0; i < q.count && i < 64; ++i) {
      st.progs.push_back(TcAttached{ids[i], ProgName(ids[i])});
    }
    return st;
  }
  auto Attach(int ifindex, TcHook hook, int prog_fd, uint32_t replace_id,
              uint64_t revision) -> int override {
    LIBBPF_OPTS(bpf_prog_attach_opts, a);
    int old_fd = -1;
    if (replace_id != 0) {
      old_fd = bpf_prog_get_fd_by_id(replace_id);
      if (old_fd < 0) return -errno;
      a.flags = BPF_F_REPLACE;
      a.replace_fd = old_fd;
    }
    a.expected_revision = revision;
    int err = bpf_prog_attach_opts(prog_fd, ifindex, TcxAttachType(hook), &a);
    if (old_fd >= 0) close(old_fd);
    return err;
  }
  auto Detach(int ifindex, TcHook hook, uint32_t id) -> int override {
    int fd = bpf_prog_get_fd_by_id(id);
    if (fd < 0) return -errno;
    LIBBPF_OPTS(bpf_prog_detach_opts, d);
    int err = bpf_prog_detach_opts(fd, ifindex, TcxAttachType(hook), &d);
    close(fd);
    return err;
  }
};

/// Legacy clsact, one fixed filter slot per direction.
class ClsactKernel final : public TcKernel {
 public:
  auto Mode() const -> TcMode override { return TcMode::kClsact; }
  auto Prepare(int ifindex, bool* created) -> int override {
    auto h = ClsactHook(ifindex, TcHook::kIngress);
    h.attach_point = static_cast<enum bpf_tc_attach_point>(BPF_TC_INGRESS |
                                                           BPF_TC_EGRESS);
    int err = bpf_tc_hook_create(&h);
    if (created != nullptr) *created = err == 0;
    return err == -EEXIST ? 0 : err;
  }
  auto Release(int ifindex) -> void override {
    auto h = ClsactHook(ifindex, TcHook::kIngress);
    h.attach_point = static_cast<enum bpf_tc_attach_point>(BPF_TC_INGRESS |
                                                           BPF_TC_EGRESS);
    bpf_tc_hook_destroy(&h);
  }
  auto Query(int ifindex, TcHook hook)
      -> std::expected<TcHookState, int> override {
    auto h = ClsactHook(ifindex, hook);
    LIBBPF_OPTS(bpf_tc_opts, o);
    o.handle = kEndpointHandle;
    o.priority = kEndpointPriority;
    TcHookState st;
    int err = bpf_tc_query(&h, &o);
    if (err == -ENOENT || err == -EINVAL) return st;
    if (err) return std::unexpected(err);
    if (o.prog_id != 0) {
      st.progs.push_back(TcAttached{o.prog_id, ProgName(o.prog_id)});
    }
    return st;
  }
  auto Attach(int ifindex, TcHook hook, int prog_fd, uint32_t replace_id,
              [[maybe_unused]] uint64_t revision) -> int override {
    auto h = ClsactHook(ifindex, hook);
    LIBBPF_OPTS(bpf_tc_opts, o);
    o.handle = kEndpointHandle;
    o.priority = kEndpointPriority;
    o.prog_fd = prog_fd;
    o.flags = replace_id != 0 ? BPF_TC_F_REPLACE : 0;
    return bpf_tc_attach(&h, &o);
  }
  auto Detach(int ifindex, TcHook hook, [[maybe_unused]] uint32_t id)
      -> int override {
    auto h = ClsactHook(ifindex, hook);
    LIBBPF_OPTS(bpf_tc_opts, o);
    o.handle = kEndpointHandle;
    o.priority = kEndpointPriority;
    return bpf_tc_detach(&h, &o);
  }
};

class BpfEndpointMap final : public EndpointIdentityMap {
 public:
  explicit BpfEndpointMap(int fd) : fd_(fd) {}
  auto Set(int ifindex, uint32_t ident) -> int override {
    uint32_t key = static_cast<uint32_t>(ifindex);
    return bpf_map_update_elem(fd_, &key, &ident, BPF_ANY) ? -errno : 0;
  }
  auto Erase(int ifindex) -> int override {
    uint32_t key = static_cast<uint32_t>(ifindex);
    if (bpf_map_delete_elem(fd_, &key) != 0 && errno != ENOENT) {
      return -errno;
    }
    return 0;
  }

 private:
  int fd_;
};

/// The two address maps behind one interface: v4 keyed by the 4-byte
/// address, v6 by the 16. A family whose map the bundle lacks is a
/// no-op, as the identity map is when nothing reads it.
class BpfEndpointAddressMap final : public EndpointAddressMap {
 public:
  BpfEndpointAddressMap(int v4_fd, int v6_fd) : v4_(v4_fd), v6_(v6_fd) {}
  auto Set(const EndpointAddr& addr, const EndpointAddrValue& value)
      -> int override {
    int fd = addr.family == AF_INET ? v4_ : v6_;
    if (fd < 0) return 0;
    return bpf_map_update_elem(fd, addr.bytes.data(), &value, BPF_ANY)
               ? -errno
               : 0;
  }
  auto Erase(const EndpointAddr& addr) -> int override {
    int fd = addr.family == AF_INET ? v4_ : v6_;
    if (fd < 0) return 0;
    if (bpf_map_delete_elem(fd, addr.bytes.data()) != 0 && errno != ENOENT) {
      return -errno;
    }
    return 0;
  }

 private:
  int v4_;
  int v6_;
};

auto Errno(int err) -> std::string {
  return std::strerror(err < 0 ? -err : err);
}

auto AddrsJson(const std::vector<EndpointAddr>& addrs) -> json {
  json out = json::array();
  for (const auto& a : addrs) out.push_back(a.Text());
  return out;
}

/// The entry every address of `ep` gets, under the zone id `zone_id`.
auto AddrValue(const Endpoint& ep, uint32_t zone_id) -> EndpointAddrValue {
  EndpointAddrValue v = {};
  v.ifindex = static_cast<uint32_t>(ep.ifindex);
  v.ident = ep.ident;
  v.zone = zone_id;
  std::copy(ep.mac.begin(), ep.mac.end(), v.mac);
  std::copy(ep.host_mac.begin(), ep.host_mac.end(), v.host_mac);
  return v;
}

/// Write every address of `ep` into `addr_map`. All or nothing: on a
/// failure the ones written are erased again.
auto WriteAddrs(EndpointAddressMap* addr_map, const ZoneBundleHandles& bundle,
                const Endpoint& ep) -> std::expected<void, std::string> {
  if (addr_map == nullptr || ep.addrs.empty()) return {};
  auto zid = bundle.endpoint_zone_ids.find(ep.zone);
  if (zid == bundle.endpoint_zone_ids.end()) {
    return std::unexpected(std::format(
        "the bundle names no zone id for endpoints zone '{}'; recompile "
        "it with this fwl", ep.zone));
  }
  const EndpointAddrValue value = AddrValue(ep, zid->second);
  for (size_t i = 0; i < ep.addrs.size(); ++i) {
    int err = addr_map->Set(ep.addrs[i], value);
    if (err) {
      for (size_t j = 0; j < i; ++j) addr_map->Erase(ep.addrs[j]);
      return std::unexpected(std::format("address map write {}: {}",
                                         ep.addrs[i].Text(), Errno(err)));
    }
  }
  return {};
}

auto EraseAddrs(EndpointAddressMap* addr_map,
                const std::vector<EndpointAddr>& addrs) -> void {
  if (addr_map == nullptr) return;
  for (const auto& a : addrs) addr_map->Erase(a);
}

/// The endpoint other than `self` that owns `addr`, or empty.
auto OwnerOf(const EndpointMgr& mgr, const EndpointAddr& addr,
             const std::string& self) -> std::string {
  for (const auto& [name, ep] : mgr.endpoints) {
    if (name == self) continue;
    for (const auto& a : ep.addrs) {
      if (a == addr) return name;
    }
  }
  return {};
}

/// `fwl_ep_stats`, summed across CPUs, by slot name (IV-A3): what
/// deliveries did since the bundle was loaded.
auto ReadDeliveryStats(int fd) -> json {
  static constexpr const char* kNames[] = {"delivered", "miss", "ttl",
                                           "not_ip"};
  static_assert(std::size(kNames) == kFwlEpStatSlots);
  const int ncpu = libbpf_num_possible_cpus();
  json out = json::object();
  if (ncpu <= 0) return out;
  std::vector<uint64_t> per_cpu(static_cast<size_t>(ncpu));
  for (uint32_t slot = 0; slot < kFwlEpStatSlots; ++slot) {
    if (bpf_map_lookup_elem(fd, &slot, per_cpu.data()) != 0) continue;
    uint64_t total = 0;
    for (uint64_t v : per_cpu) total += v;
    out[kNames[slot]] = total;
  }
  return out;
}

/// `fwl_ep_guard`, summed across CPUs, by slot name: what the source
/// check dropped since the bundle was loaded.
auto ReadGuardStats(int fd) -> json {
  static constexpr const char* kNames[] = {"src4", "src6", "arp", "l2"};
  static_assert(std::size(kNames) == kFwlEpGuardSlots);
  const int ncpu = libbpf_num_possible_cpus();
  json out = json::object();
  if (ncpu <= 0) return out;
  std::vector<uint64_t> per_cpu(static_cast<size_t>(ncpu));
  for (uint32_t slot = 0; slot < kFwlEpGuardSlots; ++slot) {
    if (bpf_map_lookup_elem(fd, &slot, per_cpu.data()) != 0) continue;
    uint64_t total = 0;
    for (uint64_t v : per_cpu) total += v;
    out[kNames[slot]] = total;
  }
  return out;
}

/// Whether `zone`'s @tc_ingress program checks its endpoints' sources.
auto SourceChecked(const ZoneBundleHandles& bundle, const std::string& zone)
    -> bool {
  for (const auto& z : bundle.endpoint_source_checked) {
    if (z == zone) return true;
  }
  return false;
}

auto AddrCount(const EndpointMgr& mgr) -> size_t {
  size_t n = 0;
  for (const auto& [name, ep] : mgr.endpoints) n += ep.addrs.size();
  return n;
}

/// The bundle's program for (zone, hook), or nullptr.
auto FindProgram(const ZoneBundleHandles& bundle, const std::string& zone,
                 TcHook hook) -> const EndpointProgram* {
  for (const auto& p : bundle.endpoint_programs) {
    if (p.zone == zone && p.hook == hook) return &p;
  }
  return nullptr;
}

/// Put `prog` on one hook, replacing fd's own program there atomically
/// and refusing anybody else's.
auto BindHook(TcKernel& k, const std::string& ifname, int ifindex,
              TcHook hook, const EndpointProgram& prog)
    -> std::expected<void, std::string> {
  auto st = k.Query(ifindex, hook);
  if (!st) {
    return std::unexpected(std::format(
        "{} {}: cannot read the hook ({})", ifname, TcHookName(hook),
        Errno(st.error())));
  }
  std::vector<uint32_t> ours;
  for (const auto& p : st->progs) {
    if (!IsFwlTcProgramName(p.name)) {
      return std::unexpected(std::format(
          "{} (ifindex {}) already runs tc program id {} '{}' on {} ({}), "
          "which fd did not attach; refusing to put a policy beside or "
          "in place of it. Remove it first if it is meant to go.",
          ifname, ifindex, p.id, p.name.empty() ? "?" : p.name,
          TcHookName(hook), TcModeName(k.Mode())));
    }
    if (p.id != prog.prog_id) ours.push_back(p.id);
  }
  bool present = false;
  for (const auto& p : st->progs) present |= p.id == prog.prog_id;
  if (!present) {
    uint32_t replace = ours.empty() ? 0 : ours.front();
    int err = k.Attach(ifindex, hook, prog.prog_fd, replace, st->revision);
    if (err) {
      return std::unexpected(std::format(
          "{} {}: attach {} failed: {}", ifname, TcHookName(hook),
          prog.name, Errno(err)));
    }
    if (!ours.empty()) ours.erase(ours.begin());
  }
  // Anything else of ours on the hook -- a second copy left by a crash
  // between an attach and its record -- would run the policy twice.
  for (uint32_t id : ours) {
    k.Detach(ifindex, hook, id);
  }
  return {};
}

/// Take every program of fd's off one hook; leave anybody else's.
auto UnbindHook(TcKernel& k, int ifindex, TcHook hook) -> void {
  auto st = k.Query(ifindex, hook);
  if (!st) return;
  for (const auto& p : st->progs) {
    if (IsFwlTcProgramName(p.name)) k.Detach(ifindex, hook, p.id);
  }
}

// XDP NodePort acceleration: driver mode, no link.
class RealXdpKernel : public XdpKernel {
 public:
  auto Query(int ifindex) -> std::expected<XdpAttached, int> override {
    LIBBPF_OPTS(bpf_xdp_query_opts, opts);
    int err = bpf_xdp_query(ifindex, 0, &opts);
    if (err) return std::unexpected(err);
    XdpAttached out;
    out.id = opts.prog_id;
    out.driver = opts.attach_mode == XDP_ATTACHED_DRV;
    out.features = opts.feature_flags;
    if (out.id != 0) out.name = ProgName(out.id);
    out.veth = DriverName(ifindex) == "veth";
    return out;
  }

  // ETHTOOL_GDRVINFO's driver name, or "".
  static auto DriverName(int ifindex) -> std::string {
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

  auto Attach(int ifindex, int prog_fd, uint32_t replace_id)
      -> int override {
    LIBBPF_OPTS(bpf_xdp_attach_opts, opts);
    uint32_t flags = XDP_FLAGS_DRV_MODE;
    int old_fd = -1;
    if (replace_id != 0) {
      old_fd = bpf_prog_get_fd_by_id(replace_id);
      if (old_fd < 0) return -errno;
      opts.old_prog_fd = old_fd;
      flags |= XDP_FLAGS_REPLACE;
    } else {
      flags |= XDP_FLAGS_UPDATE_IF_NOEXIST;
    }
    int err = bpf_xdp_attach(ifindex, prog_fd, flags, &opts);
    if (old_fd >= 0) ::close(old_fd);
    return err;
  }

  auto Detach(int ifindex, uint32_t id) -> int override {
    int fd = bpf_prog_get_fd_by_id(id);
    if (fd < 0) return -errno;
    LIBBPF_OPTS(bpf_xdp_attach_opts, opts);
    opts.old_prog_fd = fd;
    int err = bpf_xdp_detach(ifindex, XDP_FLAGS_DRV_MODE | XDP_FLAGS_REPLACE,
                             &opts);
    ::close(fd);
    return err;
  }
};

auto FindAccel(const ZoneBundleHandles& bundle, const std::string& zone)
    -> const AccelProgram* {
  for (const auto& a : bundle.accel_programs) {
    if (a.zone == zone) return &a;
  }
  return nullptr;
}

auto UnbindEndpoint(EndpointMgr& mgr, const Endpoint& ep) -> void {
  // The XDP object first: it sends packets the tc programs would
  // otherwise police, so it never runs on an interface without them.
  UnbindAccel(mgr, ep);
  auto& k = mgr.Kernel(ep.mode);
  for (TcHook hook : kHooks) UnbindHook(k, ep.ifindex, hook);
  if (ep.created_qdisc) k.Release(ep.ifindex);
}

auto IsXdpInterface(const ZoneBundleHandles& bundle, int ifindex) -> bool {
  for (const auto& p : bundle.programs) {
    for (int idx : p.ifindexes) {
      if (idx == ifindex) return true;
    }
  }
  return false;
}

auto Refusal(std::string message) -> json {
  spdlog::warn("endpoint audit: refused: {}", message);
  return json{{"error", std::move(message)}};
}

auto SinceUs(std::chrono::steady_clock::time_point t0) -> int64_t {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now() - t0)
      .count();
}

/// The zone a request names, resolved against the bundle.
auto ResolveZone(const ZoneBundleHandles& bundle, const std::string& asked)
    -> std::expected<std::string, std::string> {
  const auto& zones = bundle.endpoint_zones;
  if (zones.empty()) {
    return std::unexpected(
        "the running policy declares no `endpoints` zone, so there is no "
        "program to attach. Declare one (`endpoints pods`) with a "
        "@tc_ingress or @tc_egress block");
  }
  if (asked.empty()) {
    if (zones.size() == 1) return zones.front();
    std::string all;
    for (const auto& z : zones) all += (all.empty() ? "" : ", ") + z;
    return std::unexpected(std::format(
        "the running policy declares several endpoints zones ({}); name "
        "one with \"zone\"", all));
  }
  for (const auto& z : zones) {
    if (z == asked) return z;
  }
  return std::unexpected(std::format(
      "'{}' is not an endpoints zone of the running policy", asked));
}

}  // namespace

auto TcModeName(TcMode mode) -> std::string_view {
  return mode == TcMode::kTcx ? "tcx" : "clsact";
}

auto ParseTcModePreference(std::string_view text)
    -> std::expected<std::optional<TcMode>, std::string> {
  if (text == "auto" || text.empty()) return std::optional<TcMode>{};
  if (text == "tcx") return std::optional<TcMode>{TcMode::kTcx};
  if (text == "clsact") return std::optional<TcMode>{TcMode::kClsact};
  return std::unexpected(std::format(
      "'{}' is not a tc attach mode (auto, tcx, clsact)", text));
}

auto IsFwlTcProgramName(std::string_view name) -> bool {
  return name.starts_with("fwl_");
}

auto MakeTcxKernel() -> std::unique_ptr<TcKernel> {
  return std::make_unique<TcxKernel>();
}

auto MakeClsactKernel() -> std::unique_ptr<TcKernel> {
  return std::make_unique<ClsactKernel>();
}

auto TcxAvailable() -> bool {
  // Loopback is ifindex 1 in every namespace. A kernel without tcx
  // rejects the attach type outright (-EINVAL); one with it answers
  // with an empty list.
  LIBBPF_OPTS(bpf_prog_query_opts, q);
  return bpf_prog_query_opts(1, BPF_TCX_INGRESS, &q) == 0;
}

auto MakeBpfEndpointMap(int fd) -> std::unique_ptr<EndpointIdentityMap> {
  if (fd < 0) return nullptr;
  return std::make_unique<BpfEndpointMap>(fd);
}

auto MakeBpfEndpointAddressMap(int v4_fd, int v6_fd)
    -> std::unique_ptr<EndpointAddressMap> {
  if (v4_fd < 0 && v6_fd < 0) return nullptr;
  return std::make_unique<BpfEndpointAddressMap>(v4_fd, v6_fd);
}

auto EndpointAddr::Text() const -> std::string {
  char buf[INET6_ADDRSTRLEN] = {};
  if (inet_ntop(family, bytes.data(), buf, sizeof(buf)) == nullptr) return "?";
  return buf;
}

auto ParseEndpointAddr(std::string_view text) -> std::optional<EndpointAddr> {
  const std::string t(text);
  EndpointAddr a;
  if (inet_pton(AF_INET, t.c_str(), a.bytes.data()) == 1) {
    a.family = AF_INET;
    return a;
  }
  if (inet_pton(AF_INET6, t.c_str(), a.bytes.data()) == 1) {
    a.family = AF_INET6;
    return a;
  }
  return std::nullopt;
}

auto ParseMac(std::string_view text) -> std::optional<Mac> {
  if (text.size() != 17) return std::nullopt;
  Mac mac{};
  for (size_t i = 0; i < 6; ++i) {
    if (i > 0 && text[i * 3 - 1] != ':') return std::nullopt;
    unsigned v = 0;
    for (size_t j = 0; j < 2; ++j) {
      const char c = text[i * 3 + j];
      v <<= 4;
      if (c >= '0' && c <= '9') {
        v |= static_cast<unsigned>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        v |= static_cast<unsigned>(c - 'a' + 10);
      } else if (c >= 'A' && c <= 'F') {
        v |= static_cast<unsigned>(c - 'A' + 10);
      } else {
        return std::nullopt;
      }
    }
    mac[i] = static_cast<uint8_t>(v);
  }
  return mac;
}

auto MacText(const Mac& mac) -> std::string {
  return std::format("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", mac[0],
                     mac[1], mac[2], mac[3], mac[4], mac[5]);
}

auto EndpointMgr::Kernel(TcMode m) const -> TcKernel& {
  auto& slot = m == TcMode::kTcx ? tcx : clsact;
  if (!slot) slot = m == TcMode::kTcx ? MakeTcxKernel() : MakeClsactKernel();
  return *slot;
}

auto EndpointMgr::Xdp() const -> XdpKernel& {
  if (!xdp) xdp = MakeXdpKernel();
  return *xdp;
}

auto MakeXdpKernel() -> std::unique_ptr<XdpKernel> {
  return std::make_unique<RealXdpKernel>();
}

auto BindAccel(EndpointMgr& mgr, const ZoneBundleHandles& bundle,
               Endpoint& ep) -> void {
  const AccelProgram* a = FindAccel(bundle, ep.zone);
  if (a == nullptr) {
    // No object for the zone (any more): ours, if we put one on, comes
    // off. A zone that never asked never has the kernel asked.
    UnbindAccel(mgr, ep);
    auto why = bundle.accel_inactive.find(ep.zone);
    ep.accel = why != bundle.accel_inactive.end()
                   ? "inactive: " + why->second
                   : std::string{};
    ep.accel_id = 0;
    return;
  }
  auto& k = mgr.Xdp();
  auto st = k.Query(ep.ifindex);
  if (!st) {
    ep.accel = std::format("failed: query: {}", Errno(st.error()));
    ep.accel_id = 0;
    spdlog::warn("endpoint audit: {}: XDP acceleration {}", ep.ifname,
                 ep.accel);
    return;
  }
  if (st->veth && (!mgr.accel_on_veth ||
                   (st->features & NETDEV_XDP_ACT_NDO_XMIT) == 0)) {
    // A veth's XDP_TX would hand every frame to a peer that drops it:
    // the uplink of a kind node, whose host-side peer has neither GRO
    // nor XDP. Ours, if there, comes off; the tc programs do it all.
    if (st->id != 0 && st->name == kAccelProgramName) {
      Endpoint was = ep;
      was.accel_id = st->id;
      UnbindAccel(mgr, was);
    }
    ep.accel =
        !mgr.accel_on_veth
            ? "unsupported: a veth, whose frames may carry their sender's "
              "partial checksum, which XDP cannot see "
              "(endpoints.xdp_on_veth)"
            : "unsupported: a veth whose peer takes no XDP frames (no XDP "
              "program, nor GRO, on the peer), where XDP_TX would drop "
              "them";
    ep.accel_id = 0;
    spdlog::warn("endpoint audit: {}: XDP NodePort acceleration off: {}",
                 ep.ifname, ep.accel);
    return;
  }
  if (st->id == a->prog_id) {
    ep.accel = "driver";
    ep.accel_id = a->prog_id;
    return;
  }
  uint32_t replace = 0;
  if (st->id != 0) {
    if (st->name != kAccelProgramName) {
      // Someone else's: never evicted (the rule the XDP zones follow).
      ep.accel = std::format("foreign: {}", st->name);
      ep.accel_id = 0;
      spdlog::warn("endpoint audit: {}: XDP program {} (id {}) is not "
                   "fd's; NodePort acceleration stays off here", ep.ifname,
                   st->name, st->id);
      return;
    }
    replace = st->id;
  }
  int err = k.Attach(ep.ifindex, a->prog_fd, replace);
  if (err) {
    ep.accel = err == -EOPNOTSUPP || err == -EINVAL
                   ? std::format("unsupported: {}", Errno(err))
                   : std::format("failed: {}", Errno(err));
    ep.accel_id = 0;
    spdlog::warn("endpoint audit: {}: no native XDP ({}); the tc programs "
                 "do every NodePort's work here", ep.ifname, Errno(err));
    return;
  }
  ep.accel = "driver";
  ep.accel_id = a->prog_id;
  spdlog::info("endpoint audit: {}: XDP NodePort acceleration on (prog id "
               "{}, driver mode{})", ep.ifname, a->prog_id,
               replace != 0 ? std::format(", replacing id {}", replace)
                            : std::string{});
}

auto UnbindAccel(EndpointMgr& mgr, const Endpoint& ep) -> void {
  if (ep.accel_id == 0) return;
  auto st = mgr.Xdp().Query(ep.ifindex);
  if (!st || st->id == 0 || st->name != kAccelProgramName) return;
  int err = mgr.Xdp().Detach(ep.ifindex, st->id);
  if (err) {
    spdlog::warn("endpoint audit: {}: detach XDP program id {}: {}",
                 ep.ifname, st->id, Errno(err));
  }
}

auto AccelStatus(const EndpointMgr& mgr, const ZoneBundleHandles& bundle)
    -> json {
  json out = json::object();
  auto zone_of = [&](const std::string& zone) -> json {
    json eps = json::object();
    for (const auto& [name, ep] : mgr.endpoints) {
      if (ep.zone == zone) eps[name] = ep.accel;
    }
    return eps;
  };
  for (const auto& a : bundle.accel_programs) {
    json z{{"active", true}, {"program", a.name}, {"prog_id", a.prog_id},
           {"mode", "driver"}, {"endpoints", zone_of(a.zone)}};
    if (a.stats_fd >= 0) {
      z["stats"] = NameSlots(kXdpStatNames, ReadPerCpuSlots(a.stats_fd));
    }
    out[a.zone] = std::move(z);
  }
  for (const auto& [zone, why] : bundle.accel_inactive) {
    out[zone] = json{{"active", false}, {"reason", why},
                     {"endpoints", zone_of(zone)}};
  }
  return out;
}

auto EndpointMgr::Mode() -> TcMode {
  if (!mode) {
    if (preference) {
      mode = preference;
    } else {
      bool tcx_ok = tcx_available ? tcx_available() : TcxAvailable();
      mode = tcx_ok ? TcMode::kTcx : TcMode::kClsact;
    }
    spdlog::info("endpoints: tc programs attach with {}{}",
                 TcModeName(*mode),
                 preference ? " (configured)" : "");
  }
  return *mode;
}

auto EndpointMgr::IfIndex(const std::string& name) const -> int {
  if (ifindex_of) return ifindex_of(name);
  return static_cast<int>(if_nametoindex(name.c_str()));
}

auto EndpointMgr::WriteZoneAddr(int fd, uint32_t addr) const -> int {
  if (write_zone_addr) return write_zone_addr(fd, addr);
  uint32_t key = 0;
  FwlNatCfg cfg{addr};
  return bpf_map_update_elem(fd, &key, &cfg, BPF_ANY) ? -errno : 0;
}

auto EndpointMgr::WriteZoneAddr6(int fd,
                                 const std::array<uint8_t, 16>& addr) const
    -> int {
  if (write_zone_addr6) return write_zone_addr6(fd, addr);
  uint32_t key = 0;
  FwlNat6Cfg cfg{};
  std::memcpy(cfg.masq_addr, addr.data(), sizeof(cfg.masq_addr));
  return bpf_map_update_elem(fd, &key, &cfg, BPF_ANY) ? -errno : 0;
}

auto ZoneAddress6(const EndpointMgr& mgr, const std::string& zone)
    -> std::array<uint8_t, 16> {
  for (const auto& [name, ep] : mgr.endpoints) {
    if (ep.zone != zone) continue;
    for (const auto& a : ep.addrs) {
      if (a.family == AF_INET6) return a.bytes;
    }
  }
  return {};
}

auto ZoneAddress(const EndpointMgr& mgr, const std::string& zone)
    -> uint32_t {
  for (const auto& [name, ep] : mgr.endpoints) {
    if (ep.zone != zone) continue;
    for (const auto& a : ep.addrs) {
      if (a.family != AF_INET) continue;
      uint32_t addr = 0;
      std::memcpy(&addr, a.bytes.data(), sizeof(addr));
      return addr;
    }
  }
  return 0;
}

auto WriteZoneAddresses(const EndpointMgr& mgr,
                        const ZoneBundleHandles& bundle) -> void {
  for (const auto& [zone, fds] : bundle.endpoint_nat_cfg) {
    const uint32_t addr = ZoneAddress(mgr, zone);
    char text[INET_ADDRSTRLEN] = {};
    inet_ntop(AF_INET, &addr, text, sizeof(text));
    for (int fd : fds) {
      int err = mgr.WriteZoneAddr(fd, addr);
      if (err) {
        spdlog::error("endpoints zone '{}': cannot write its address {} "
                      "(map fd {}): {}; it does not translate until it "
                      "is written", zone, text, fd, Errno(err));
      }
    }
    if (addr == 0) {
      spdlog::warn("endpoints zone '{}' translates sources and no "
                   "endpoint attached to it has an IPv4 address: nothing "
                   "is masqueraded or sent on until one is", zone);
    } else {
      spdlog::info("endpoints zone '{}' address {}", zone, text);
    }
  }
  // The zones that translate IPv6 too, into their IPv6 slots.
  for (const auto& [zone, fds] : bundle.endpoint_nat6_cfg) {
    const auto addr = ZoneAddress6(mgr, zone);
    char text[INET6_ADDRSTRLEN] = {};
    inet_ntop(AF_INET6, addr.data(), text, sizeof(text));
    for (int fd : fds) {
      int err = mgr.WriteZoneAddr6(fd, addr);
      if (err) {
        spdlog::error("endpoints zone '{}': cannot write its IPv6 address "
                      "{} (map fd {}): {}; it does not translate IPv6 "
                      "until it is written", zone, text, fd, Errno(err));
      }
    }
    if (addr == std::array<uint8_t, 16>{}) {
      spdlog::warn("endpoints zone '{}' translates IPv6 and no endpoint "
                   "attached to it has an IPv6 address: no IPv6 is "
                   "masqueraded or sent on until one is", zone);
    } else {
      spdlog::info("endpoints zone '{}' IPv6 address {}", zone, text);
    }
  }
}

auto EndpointMgr::MacOf(const std::string& name) const -> std::optional<Mac> {
  if (mac_of) return mac_of(name);
  int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return std::nullopt;
  struct ifreq ifr = {};
  std::snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name.c_str());
  const int rc = ioctl(fd, SIOCGIFHWADDR, &ifr);
  close(fd);
  if (rc != 0) return std::nullopt;
  Mac mac{};
  for (size_t i = 0; i < mac.size(); ++i) {
    mac[i] = static_cast<uint8_t>(ifr.ifr_hwaddr.sa_data[i]);
  }
  return mac;
}

auto ParseEndpointRequest(std::string_view payload, bool need_ident)
    -> std::expected<EndpointRequest, std::string> {
  json j;
  try {
    j = json::parse(payload);
  } catch (const std::exception& e) {
    return std::unexpected(std::format("payload is not JSON: {}", e.what()));
  }
  if (!j.is_object()) return std::unexpected("payload is not an object");
  EndpointRequest r;
  if (!j.contains("ifname") || !j["ifname"].is_string() ||
      j["ifname"].get<std::string>().empty()) {
    return std::unexpected("\"ifname\" is required: the endpoint's interface");
  }
  r.ifname = j["ifname"].get<std::string>();
  if (r.ifname.size() >= IF_NAMESIZE) {
    return std::unexpected(
        std::format("'{}' is longer than an interface name can be", r.ifname));
  }
  if (j.contains("zone")) {
    if (!j["zone"].is_string()) return std::unexpected("\"zone\" is a name");
    r.zone = j["zone"].get<std::string>();
  }
  if (j.contains("ident")) {
    const auto& v = j["ident"];
    const bool non_negative =
        v.is_number_unsigned() ||
        (v.is_number_integer() && v.get<int64_t>() >= 0);
    if (!non_negative) {
      return std::unexpected("\"ident\" must be an identity, 1..4294967295");
    }
    r.ident = v.get<uint64_t>();
  }
  if (j.contains("addrs")) {
    if (!j["addrs"].is_array()) {
      return std::unexpected("\"addrs\" is a list of addresses");
    }
    std::vector<EndpointAddr> addrs;
    for (const auto& a : j["addrs"]) {
      auto parsed =
          a.is_string() ? ParseEndpointAddr(a.get<std::string>())
                        : std::nullopt;
      if (!parsed) {
        return std::unexpected(std::format(
            "{} is not an IPv4 or IPv6 address", a.dump()));
      }
      for (const auto& b : addrs) {
        if (b.family == parsed->family) {
          return std::unexpected(std::format(
              "{} and {}: an endpoint has one address per family",
              b.Text(), parsed->Text()));
        }
      }
      addrs.push_back(*parsed);
    }
    r.addrs = std::move(addrs);
  }
  if (j.contains("mac")) {
    auto mac = j["mac"].is_string() ? ParseMac(j["mac"].get<std::string>())
                                    : std::nullopt;
    if (!mac) {
      return std::unexpected(std::format(
          "{} is not a MAC address (02:00:00:00:02:02)", j["mac"].dump()));
    }
    r.mac = *mac;
  }
  if (r.addrs && !r.addrs->empty() && !r.mac) {
    return std::unexpected(
        "\"mac\" is required with addresses: a delivered frame is "
        "addressed to the pod's own MAC, and fd cannot read it from the "
        "node");
  }
  if (need_ident) {
    if (!r.ident) {
      return std::unexpected(
          "\"ident\" is required: the identity `pkt.endpoint` reads for "
          "this endpoint");
    }
    if (*r.ident == 0) {
      return std::unexpected(
          "identity 0 is world, what an interface with no entry reads as; "
          "an endpoint attached as 0 would be indistinguishable from one "
          "fd knows nothing about");
    }
    if (*r.ident > std::numeric_limits<uint32_t>::max()) {
      return std::unexpected(std::format(
          "identity {} is outside 1..4294967295", *r.ident));
    }
  }
  return r;
}

auto AttachEndpoint(EndpointMgr& mgr, const ZoneBundleHandles& bundle,
                    EndpointIdentityMap* map, const EndpointRequest& req,
                    EndpointAddressMap* addr_map) -> json {
  const auto t0 = std::chrono::steady_clock::now();
  // A relabel that names no zone keeps the endpoint's own: with several
  // endpoints zones (pods, the uplink) an agent relabelling a pod must
  // not have to say again where it was attached.
  std::string asked = req.zone;
  if (asked.empty()) {
    if (auto known = mgr.endpoints.find(req.ifname);
        known != mgr.endpoints.end()) {
      asked = known->second.zone;
    }
  }
  auto zone = ResolveZone(bundle, asked);
  if (!zone) return Refusal(zone.error());
  const uint32_t ident = static_cast<uint32_t>(req.ident.value_or(0));
  if (ident == 0) return Refusal("an attach needs an identity other than 0");
  const int ifindex = mgr.IfIndex(req.ifname);
  if (ifindex <= 0) {
    return Refusal(std::format("no interface '{}' on this host", req.ifname));
  }
  if (IsXdpInterface(bundle, ifindex)) {
    return Refusal(std::format(
        "'{}' is an interface of a zone the policy attaches XDP to; an "
        "endpoint is a pod's own interface", req.ifname));
  }

  // IV-A3: an address belongs to one endpoint. Checked before anything
  // is written, against every endpoint but this interface's own record.
  if (req.addrs) {
    for (const auto& a : *req.addrs) {
      const std::string owner = OwnerOf(mgr, a, req.ifname);
      if (!owner.empty()) {
        return Refusal(std::format(
            "{} is endpoint '{}''s address; detach it, or attach it "
            "without the address, first", a.Text(), owner));
      }
    }
  }

  // Already attached: a relabel, or a veth made again under its name.
  auto it = mgr.endpoints.find(req.ifname);
  if (it != mgr.endpoints.end()) {
    if (it->second.zone != *zone) {
      return Refusal(std::format(
          "'{}' is attached in endpoints zone '{}'; detach it before "
          "attaching it to '{}'", req.ifname, it->second.zone, *zone));
    }
    if (it->second.ifindex == ifindex) {
      Endpoint& ep = it->second;
      const uint32_t before = ep.ident;
      Endpoint next = ep;
      next.ident = ident;
      if (req.addrs) next.addrs = *req.addrs;
      if (req.mac) next.mac = *req.mac;
      if (!next.addrs.empty() && next.mac == Mac{}) {
        return Refusal(std::format(
            "{}: addresses need the pod's \"mac\"", req.ifname));
      }
      const bool readdressed =
          next.addrs != ep.addrs || next.mac != ep.mac;
      if (map != nullptr && before != ident) {
        int err = map->Set(ifindex, ident);
        if (err) {
          return Refusal(std::format("relabel {}: endpoint map write: {}",
                                   req.ifname, Errno(err)));
        }
      }
      // Every address entry carries the identity, so a relabel rewrites
      // them all; addresses dropped from the set go after the new ones
      // are in.
      if (before != ident || readdressed) {
        auto written = WriteAddrs(addr_map, bundle, next);
        if (!written) {
          if (map != nullptr && before != ident) map->Set(ifindex, before);
          return Refusal(std::format("relabel {}: {}", req.ifname,
                                     written.error()));
        }
        std::vector<EndpointAddr> gone;
        for (const auto& a : ep.addrs) {
          if (std::find(next.addrs.begin(), next.addrs.end(), a) ==
              next.addrs.end()) {
            gone.push_back(a);
          }
        }
        EraseAddrs(addr_map, gone);
      }
      ep = next;
      if (readdressed) WriteZoneAddresses(mgr, bundle);
      WriteEndpointRecord(mgr);
      spdlog::info("endpoint audit: relabel {} (ifindex {}) {} -> {} in {} "
                   "addrs {}{} ({} us)", req.ifname, ifindex, before,
                   ident, *zone, AddrsJson(ep.addrs).dump(),
                   readdressed ? " (readdressed)" : "", SinceUs(t0));
      return json{{"ok", true}, {"endpoint", req.ifname},
                  {"ifindex", ifindex}, {"ident", ident},
                  {"previous_ident", before}, {"zone", *zone},
                  {"relabelled", before != ident},
                  {"readdressed", readdressed}, {"attached", false},
                  {"addrs", AddrsJson(ep.addrs)},
                  {"mode", TcModeName(ep.mode)},
                  {"elapsed_us", SinceUs(t0)}};
    }
    spdlog::info("endpoint audit: {} was ifindex {} and is now {}; the "
                 "old record is dropped", req.ifname, it->second.ifindex,
                 ifindex);
    EraseAddrs(addr_map, it->second.addrs);
    if (map != nullptr) map->Erase(it->second.ifindex);
    mgr.endpoints.erase(it);
  }

  if (mgr.endpoints.size() >= bundle.endpoint_map_max &&
      bundle.endpoint_map_max > 0) {
    return Refusal(std::format(
        "{} endpoints are attached and the endpoint map holds {}; "
        "refusing rather than evicting one", mgr.endpoints.size(),
        bundle.endpoint_map_max));
  }

  Endpoint ep;
  ep.ifname = req.ifname;
  ep.ifindex = ifindex;
  ep.ident = ident;
  ep.zone = *zone;
  if (req.addrs) ep.addrs = *req.addrs;
  if (req.mac) ep.mac = *req.mac;
  if (!ep.addrs.empty()) {
    if (bundle.endpoint_addr_max > 0 &&
        AddrCount(mgr) + ep.addrs.size() > bundle.endpoint_addr_max) {
      return Refusal(std::format(
          "{} endpoint addresses are recorded and the address maps hold "
          "{}; refusing rather than evicting one", AddrCount(mgr),
          bundle.endpoint_addr_max));
    }
    // The source a delivered frame carries: the node's side of the veth,
    // as a frame the kernel routed to the pod would.
    auto host_mac = mgr.MacOf(req.ifname);
    if (!host_mac) {
      return Refusal(std::format("attach {}: cannot read its MAC",
                                 req.ifname));
    }
    ep.host_mac = *host_mac;
  }
  ep.mode = mgr.Mode();
  auto& k = mgr.Kernel(ep.mode);

  // The identity first: once a program is on the interface, every
  // packet it sees must already read as this pod.
  if (map != nullptr) {
    int err = map->Set(ifindex, ident);
    if (err) {
      return Refusal(std::format("attach {}: endpoint map write: {}",
                               req.ifname, Errno(err)));
    }
  }
  int perr = k.Prepare(ifindex, &ep.created_qdisc);
  if (perr) {
    if (map != nullptr) map->Erase(ifindex);
    return Refusal(std::format("attach {}: {} hook: {}", req.ifname,
                             TcModeName(ep.mode), Errno(perr)));
  }
  std::vector<std::string> hooks;
  for (TcHook hook : kHooks) {
    const EndpointProgram* prog = FindProgram(bundle, *zone, hook);
    if (prog == nullptr) continue;
    auto bound = BindHook(k, req.ifname, ifindex, hook, *prog);
    if (!bound) {
      // All or nothing: the hook already done comes back off, so a
      // refusal leaves the interface exactly as it was found.
      for (TcHook h : kHooks) {
        if (h == hook) break;
        UnbindHook(k, ifindex, h);
      }
      if (ep.created_qdisc) k.Release(ifindex);
      if (map != nullptr) map->Erase(ifindex);
      return Refusal(bound.error());
    }
    hooks.emplace_back(TcHookName(hook));
  }
  // IV-A3: the addresses last. From here other pods' deliveries reach
  // this veth, and its egress program is already on to police them.
  auto written = WriteAddrs(addr_map, bundle, ep);
  if (!written) {
    for (TcHook h : kHooks) UnbindHook(k, ifindex, h);
    if (ep.created_qdisc) k.Release(ifindex);
    if (map != nullptr) map->Erase(ifindex);
    return Refusal(std::format("attach {}: {}", req.ifname, written.error()));
  }
  mgr.endpoints[req.ifname] = ep;
  if (!ep.addrs.empty()) WriteZoneAddresses(mgr, bundle);
  // XDP NodePort acceleration last: once the tc programs are on and
  // the zone's address is written, so the XDP object never runs ahead
  // of the code it stands in front of.
  BindAccel(mgr, bundle, mgr.endpoints[req.ifname]);
  ep = mgr.endpoints[req.ifname];
  if (!WriteEndpointRecord(mgr)) {
    spdlog::warn("endpoints: cannot write {}; a restart will not adopt {}",
                 mgr.record_path, req.ifname);
  }
  spdlog::info("endpoint audit: attach {} (ifindex {}) ident {} zone {} "
               "via {} [{}] addrs {} ({} attached, {} us)", req.ifname,
               ifindex, ident, *zone, TcModeName(ep.mode),
               hooks.empty() ? "" : hooks.front() +
                   (hooks.size() > 1 ? ", " + hooks.back() : ""),
               AddrsJson(ep.addrs).dump(), mgr.endpoints.size(),
               SinceUs(t0));
  json reply{{"ok", true}, {"endpoint", req.ifname}, {"ifindex", ifindex},
             {"ident", ident}, {"zone", *zone}, {"attached", true},
             {"relabelled", false}, {"hooks", hooks},
             {"addrs", AddrsJson(ep.addrs)},
             {"mode", TcModeName(ep.mode)},
             {"endpoints", mgr.endpoints.size()},
             {"elapsed_us", SinceUs(t0)}};
  if (!ep.addrs.empty()) {
    reply["mac"] = MacText(ep.mac);
    reply["host_mac"] = MacText(ep.host_mac);
    // Recorded either way; delivered to only when the policy delivers.
    reply["deliverable"] = bundle.endpoint_delivers;
  }
  if (!ep.accel.empty()) reply["xdp"] = ep.accel;
  if (SourceChecked(bundle, ep.zone)) {
    reply["source_check"] = true;
    if (ep.addrs.empty()) {
      // Said, not refused: an attach without addresses is still how a
      // pod is isolated before its address is known.
      reply["warning"] = std::format(
          "zone '{}' checks the source address of everything its pods "
          "send, and {} was attached with none: every IP packet it sends "
          "is dropped until it is attached with `ip`", ep.zone,
          req.ifname);
      spdlog::warn("endpoint audit: {}", reply["warning"].get<std::string>());
    }
  }
  return reply;
}

auto DetachEndpoint(EndpointMgr& mgr, EndpointIdentityMap* map,
                    const std::string& ifname, EndpointAddressMap* addr_map)
    -> json {
  const auto t0 = std::chrono::steady_clock::now();
  auto it = mgr.endpoints.find(ifname);
  if (it == mgr.endpoints.end()) {
    return json{{"ok", true}, {"endpoint", ifname}, {"detached", false},
                {"endpoints", mgr.endpoints.size()},
                {"elapsed_us", SinceUs(t0)}};
  }
  const Endpoint ep = it->second;
  // Addresses first (IV-A3), so no delivery finds this veth's egress
  // hook empty; then programs; identity last: the reverse of the
  // attach, so no packet of this interface is judged as world while it
  // is policed. An interface that no longer exists (the pod's veth went
  // with it) has nothing left to detach; the record and the entries
  // still go.
  EraseAddrs(addr_map, ep.addrs);
  if (mgr.IfIndex(ep.ifname) == ep.ifindex) UnbindEndpoint(mgr, ep);
  if (map != nullptr) map->Erase(ep.ifindex);
  mgr.endpoints.erase(it);
  WriteEndpointRecord(mgr);
  spdlog::info("endpoint audit: detach {} (ifindex {}) ident {} zone {} "
               "({} attached, {} us)", ifname, ep.ifindex, ep.ident,
               ep.zone, mgr.endpoints.size(), SinceUs(t0));
  return json{{"ok", true}, {"endpoint", ifname}, {"ifindex", ep.ifindex},
              {"ident", ep.ident}, {"zone", ep.zone}, {"detached", true},
              {"endpoints", mgr.endpoints.size()},
              {"elapsed_us", SinceUs(t0)}};
}

auto ListEndpoints(EndpointMgr& mgr, const ZoneBundleHandles& bundle)
    -> json {
  json rows = json::array();
  for (const auto& [name, ep] : mgr.endpoints) {
    json hooks = json::object();
    const bool present = mgr.IfIndex(name) == ep.ifindex;
    for (TcHook hook : kHooks) {
      const EndpointProgram* prog = FindProgram(bundle, ep.zone, hook);
      if (prog == nullptr) continue;
      bool ours = false;
      if (present) {
        auto st = mgr.Kernel(ep.mode).Query(ep.ifindex, hook);
        if (st) {
          for (const auto& p : st->progs) ours |= p.id == prog->prog_id;
        }
      }
      // Asked of the kernel, not of this record: a program removed out
      // of band must read as not attached.
      hooks[std::string(TcHookName(hook))] =
          json{{"program", prog->name}, {"prog_id", prog->prog_id},
               {"attached", ours}};
    }
    json row{{"endpoint", name}, {"ifindex", ep.ifindex},
             {"ident", ep.ident}, {"zone", ep.zone},
             {"mode", TcModeName(ep.mode)},
             {"present", present}, {"hooks", hooks},
             {"addrs", AddrsJson(ep.addrs)}};
    if (!ep.accel.empty()) row["xdp"] = ep.accel;
    if (!ep.addrs.empty()) {
      row["mac"] = MacText(ep.mac);
      row["host_mac"] = MacText(ep.host_mac);
    }
    rows.push_back(std::move(row));
  }
  json zones = json::array();
  for (const auto& z : bundle.endpoint_zones) zones.push_back(z);
  json reply{{"endpoints", rows}, {"zones", zones},
             {"capacity", bundle.endpoint_map_max},
             {"delivers", bundle.endpoint_delivers},
             {"mode", mgr.mode ? std::string(TcModeName(*mgr.mode))
                               : std::string("undecided")}};
  if (bundle.endpoint_stats_fd >= 0) {
    reply["delivery"] = ReadDeliveryStats(bundle.endpoint_stats_fd);
  }
  // Verdict counters: per endpoints zone that says `stats = on`, what
  // each of its two programs returned. Absent when none does.
  json verdicts = json::object();
  for (const auto& p : bundle.endpoint_programs) {
    if (p.verdicts_fd < 0) continue;
    verdicts[p.zone][std::string(TcHookName(p.hook))] =
        VerdictsToJson(ReadVerdictRows(p.verdicts_fd));
  }
  if (!verdicts.empty()) reply["verdicts"] = std::move(verdicts);
  json checked = json::array();
  for (const auto& z : bundle.endpoint_source_checked) checked.push_back(z);
  reply["source_check"] = checked;
  if (bundle.endpoint_guard_fd >= 0) {
    reply["spoofed"] = ReadGuardStats(bundle.endpoint_guard_fd);
  }
  // Services: what the translations did since the bundle was loaded,
  // `filtered` included where some frontend is classified by source.
  if (bundle.svc_stats_fd >= 0) {
    const auto slots = ReadPerCpuSlots(bundle.svc_stats_fd);
    reply["services"] = NameSlots(kSvcStatNames, slots);
  }
  // Masquerade: each translating zone's address, as its programs read
  // it ("" for none).
  json nat = json::object();
  for (const auto& [zone, fds] : bundle.endpoint_nat_cfg) {
    const uint32_t addr = ZoneAddress(mgr, zone);
    char text[INET_ADDRSTRLEN] = {};
    if (addr != 0) inet_ntop(AF_INET, &addr, text, sizeof(text));
    nat[zone] = std::string(text);
  }
  reply["zone_addresses"] = nat;
  if (auto accel = AccelStatus(mgr, bundle); !accel.empty()) {
    reply["accelerate"] = std::move(accel);
  }
  // The IPv6 ones, only where a zone translates IPv6.
  if (!bundle.endpoint_nat6_cfg.empty()) {
    json nat6 = json::object();
    for (const auto& [zone, fds] : bundle.endpoint_nat6_cfg) {
      const auto addr = ZoneAddress6(mgr, zone);
      char text[INET6_ADDRSTRLEN] = {};
      if (addr != std::array<uint8_t, 16>{}) {
        inet_ntop(AF_INET6, addr.data(), text, sizeof(text));
      }
      nat6[zone] = std::string(text);
    }
    reply["zone_addresses6"] = nat6;
  }
  return reply;
}

auto RebindEndpoints(EndpointMgr& mgr, const ZoneBundleHandles& bundle,
                     EndpointIdentityMap* map,
                     EndpointAddressMap* addr_map) -> EndpointRebindReport {
  EndpointRebindReport report;
  std::vector<std::string> drop;
  // The new bundle's address slots are new maps: written before any of
  // its programs goes on a hook, so none of them runs without one.
  WriteZoneAddresses(mgr, bundle);
  for (auto& entry : mgr.endpoints) {
    const std::string& name = entry.first;
    Endpoint& ep = entry.second;
    auto give_up = [&](std::string why) {
      report.dropped.push_back(std::format("{}: {}", name, why));
      drop.push_back(name);
    };
    if (mgr.IfIndex(name) != ep.ifindex) {
      // Gone, or made again for some other pod. Its tc state went with
      // the old device; whatever has the name now is not this record.
      give_up("the interface is gone or was made again");
      if (map != nullptr) map->Erase(ep.ifindex);
      continue;
    }
    bool declared = false;
    for (const auto& z : bundle.endpoint_zones) declared |= z == ep.zone;
    if (!declared) {
      UnbindEndpoint(mgr, ep);
      give_up(std::format("the policy no longer declares zone '{}'",
                          ep.zone));
      continue;
    }
    if (map != nullptr) {
      int err = map->Set(ep.ifindex, ep.ident);
      if (err) {
        UnbindEndpoint(mgr, ep);
        give_up(std::format("endpoint map write: {}", Errno(err)));
        continue;
      }
    }
    // The addresses go into the new bundle's maps BEFORE its programs
    // replace the old ones on this veth, under the zone id the new
    // bundle gives the zone. An attach orders them the other way, so a
    // delivery never finds an empty egress hook; here the hook is never
    // empty -- the old program is on it until the atomic replace -- and
    // the new maps are read by nothing until a new program is on some
    // hook. Written after, the new ingress program's source check would
    // drop everything the pod sent between the replace and the write.
    auto written = WriteAddrs(addr_map, bundle, ep);
    if (!written) {
      UnbindEndpoint(mgr, ep);
      if (map != nullptr) map->Erase(ep.ifindex);
      give_up(written.error());
      continue;
    }
    auto& k = mgr.Kernel(ep.mode);
    bool ok = true;
    for (TcHook hook : kHooks) {
      const EndpointProgram* prog = FindProgram(bundle, ep.zone, hook);
      if (prog == nullptr) {
        UnbindHook(k, ep.ifindex, hook);
        continue;
      }
      auto bound = BindHook(k, name, ep.ifindex, hook, *prog);
      if (!bound) {
        ok = false;
        EraseAddrs(addr_map, ep.addrs);
        UnbindEndpoint(mgr, ep);
        if (map != nullptr) map->Erase(ep.ifindex);
        give_up(bound.error());
        break;
      }
    }
    if (!ok) continue;
    BindAccel(mgr, bundle, ep);
    ++report.moved;
  }
  for (const auto& name : drop) mgr.endpoints.erase(name);
  for (const auto& why : report.dropped) {
    spdlog::warn("endpoint audit: dropped {}", why);
  }
  WriteEndpointRecord(mgr);
  return report;
}

auto DetachAllEndpoints(EndpointMgr& mgr, EndpointIdentityMap* map,
                        EndpointAddressMap* addr_map) -> void {
  for (const auto& [name, ep] : mgr.endpoints) {
    EraseAddrs(addr_map, ep.addrs);
    if (mgr.IfIndex(name) == ep.ifindex) UnbindEndpoint(mgr, ep);
    if (map != nullptr) map->Erase(ep.ifindex);
    spdlog::info("endpoint audit: detach {} (ifindex {}): fd stopping",
                 name, ep.ifindex);
  }
  mgr.endpoints.clear();
  if (!mgr.record_path.empty()) {
    std::error_code ec;
    std::filesystem::remove(mgr.record_path, ec);
  }
}

auto ReadEndpointRecord(EndpointMgr& mgr) -> bool {
  if (mgr.record_path.empty()) return false;
  std::ifstream in(mgr.record_path);
  if (!in) return false;
  std::stringstream ss;
  ss << in.rdbuf();
  try {
    auto j = json::parse(ss.str());
    for (const auto& r : j.at("endpoints")) {
      Endpoint ep;
      ep.ifname = r.at("ifname").get<std::string>();
      ep.ifindex = r.at("ifindex").get<int>();
      ep.ident = r.at("ident").get<uint32_t>();
      ep.zone = r.at("zone").get<std::string>();
      ep.mode = r.value("mode", std::string("tcx")) == "clsact"
                    ? TcMode::kClsact
                    : TcMode::kTcx;
      ep.created_qdisc = r.value("created_qdisc", false);
      for (const auto& a : r.value("addrs", json::array())) {
        if (!a.is_string()) continue;
        if (auto parsed = ParseEndpointAddr(a.get<std::string>())) {
          ep.addrs.push_back(*parsed);
        }
      }
      if (auto m = ParseMac(r.value("mac", std::string{}))) ep.mac = *m;
      if (auto m = ParseMac(r.value("host_mac", std::string{}))) {
        ep.host_mac = *m;
      }
      // Whether our XDP object went on, so a restart into a bundle with
      // none for the zone takes it off rather than leave it sending.
      ep.accel_id = r.value("accel_id", 0U);
      if (ep.ifname.empty() || ep.ifindex <= 0 || ep.ident == 0) continue;
      mgr.endpoints[ep.ifname] = ep;
    }
  } catch (const std::exception& e) {
    spdlog::warn("endpoints: ignoring unreadable record {}: {}",
                 mgr.record_path, e.what());
    mgr.endpoints.clear();
    return false;
  }
  return true;
}

auto WriteEndpointRecord(const EndpointMgr& mgr) -> bool {
  if (mgr.record_path.empty()) return true;
  json rows = json::array();
  for (const auto& [name, ep] : mgr.endpoints) {
    json row{{"ifname", name}, {"ifindex", ep.ifindex},
             {"ident", ep.ident}, {"zone", ep.zone},
             {"mode", TcModeName(ep.mode)},
             {"created_qdisc", ep.created_qdisc}};
    if (!ep.addrs.empty()) {
      row["addrs"] = AddrsJson(ep.addrs);
      row["mac"] = MacText(ep.mac);
      row["host_mac"] = MacText(ep.host_mac);
    }
    if (ep.accel_id != 0) row["accel_id"] = ep.accel_id;
    rows.push_back(std::move(row));
  }
  const std::string tmp = mgr.record_path + ".tmp";
  {
    std::ofstream out(tmp, std::ios::trunc);
    if (!out) return false;
    out << json{{"endpoints", rows}}.dump(2) << "\n";
    if (!out) return false;
  }
  std::error_code ec;
  std::filesystem::rename(tmp, mgr.record_path, ec);
  return !ec;
}

auto DropEndpointsOnIfindex(EndpointMgr& mgr, EndpointIdentityMap* map,
                            EndpointAddressMap* addr_map, int ifindex,
                            std::string_view why)
    -> std::vector<std::string> {
  std::vector<std::string> dropped;
  for (auto it = mgr.endpoints.begin(); it != mgr.endpoints.end();) {
    const Endpoint& ep = it->second;
    if (ep.ifindex != ifindex) {
      ++it;
      continue;
    }
    // Addresses first, as on a detach: from here no delivery and no
    // source check can find this endpoint.
    EraseAddrs(addr_map, ep.addrs);
    if (map != nullptr) map->Erase(ep.ifindex);
    spdlog::warn("endpoint audit: dropped {} (ifindex {}) ident {} zone {} "
                 "addrs {}: {}", ep.ifname, ep.ifindex, ep.ident, ep.zone,
                 AddrsJson(ep.addrs).dump(), why);
    dropped.push_back(it->first);
    it = mgr.endpoints.erase(it);
  }
  if (!dropped.empty()) WriteEndpointRecord(mgr);
  return dropped;
}

auto PruneVanishedEndpoints(EndpointMgr& mgr, EndpointIdentityMap* map,
                            EndpointAddressMap* addr_map)
    -> std::vector<std::string> {
  std::vector<int> gone;
  for (const auto& [name, ep] : mgr.endpoints) {
    if (mgr.IfIndex(name) != ep.ifindex) gone.push_back(ep.ifindex);
  }
  std::vector<std::string> dropped;
  for (int ifindex : gone) {
    auto d = DropEndpointsOnIfindex(
        mgr, map, addr_map, ifindex,
        "its interface is gone or was made again (rescan)");
    dropped.insert(dropped.end(), d.begin(), d.end());
  }
  return dropped;
}

auto UnpolicedEndpoints(const EndpointMgr& mgr,
                        const ZoneBundleHandles& bundle)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& [name, ep] : mgr.endpoints) {
    if (mgr.IfIndex(name) != ep.ifindex) continue;
    for (TcHook hook : kHooks) {
      const EndpointProgram* prog = FindProgram(bundle, ep.zone, hook);
      if (prog == nullptr) continue;
      bool ours = false;
      auto st = mgr.Kernel(ep.mode).Query(ep.ifindex, hook);
      if (st) {
        for (const auto& p : st->progs) ours |= p.id == prog->prog_id;
      }
      if (!ours) {
        out.push_back(std::format("{} {}", name, TcHookName(hook)));
      }
    }
  }
  return out;
}

auto EndpointStatus(const EndpointMgr& mgr, const ZoneBundleHandles& bundle)
    -> json {
  json zones = json::array();
  for (const auto& z : bundle.endpoint_zones) zones.push_back(z);
  json checked = json::array();
  for (const auto& z : bundle.endpoint_source_checked) checked.push_back(z);
  json unpoliced = json::array();
  for (const auto& u : UnpolicedEndpoints(mgr, bundle)) unpoliced.push_back(u);
  json out{{"attached", mgr.endpoints.size()},
           {"mode", mgr.mode ? std::string(TcModeName(*mgr.mode))
                             : std::string("undecided")},
           {"zones", zones},
           {"programs", bundle.endpoint_programs.size()},
           {"source_check", checked},
           {"unpoliced", unpoliced}};
  if (auto accel = AccelStatus(mgr, bundle); !accel.empty()) {
    out["accelerate"] = std::move(accel);
  }
  return out;
}

}  // namespace f
