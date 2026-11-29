/// @file endpoints.cc
/// @brief Endpoints attached at runtime (IV-A4); see f/endpoints.h.

#include "f/endpoints.h"

#include <net/if.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <bpf/bpf.h>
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

auto Errno(int err) -> std::string {
  return std::strerror(err < 0 ? -err : err);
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

auto UnbindEndpoint(EndpointMgr& mgr, const Endpoint& ep) -> void {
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

auto EndpointMgr::Kernel(TcMode m) -> TcKernel& {
  auto& slot = m == TcMode::kTcx ? tcx : clsact;
  if (!slot) slot = m == TcMode::kTcx ? MakeTcxKernel() : MakeClsactKernel();
  return *slot;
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
                    EndpointIdentityMap* map, const EndpointRequest& req)
    -> json {
  const auto t0 = std::chrono::steady_clock::now();
  auto zone = ResolveZone(bundle, req.zone);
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

  // Already attached: a relabel, or a veth made again under its name.
  auto it = mgr.endpoints.find(req.ifname);
  if (it != mgr.endpoints.end()) {
    if (it->second.zone != *zone) {
      return Refusal(std::format(
          "'{}' is attached in endpoints zone '{}'; detach it before "
          "attaching it to '{}'", req.ifname, it->second.zone, *zone));
    }
    if (it->second.ifindex == ifindex) {
      const uint32_t before = it->second.ident;
      if (map != nullptr && before != ident) {
        int err = map->Set(ifindex, ident);
        if (err) {
          return Refusal(std::format("relabel {}: endpoint map write: {}",
                                   req.ifname, Errno(err)));
        }
      }
      it->second.ident = ident;
      WriteEndpointRecord(mgr);
      spdlog::info("endpoint audit: relabel {} (ifindex {}) {} -> {} in {} "
                   "({} us)", req.ifname, ifindex, before, ident, *zone,
                   SinceUs(t0));
      return json{{"ok", true}, {"endpoint", req.ifname},
                  {"ifindex", ifindex}, {"ident", ident},
                  {"previous_ident", before}, {"zone", *zone},
                  {"relabelled", before != ident}, {"attached", false},
                  {"mode", TcModeName(it->second.mode)},
                  {"elapsed_us", SinceUs(t0)}};
    }
    spdlog::info("endpoint audit: {} was ifindex {} and is now {}; the "
                 "old record is dropped", req.ifname, it->second.ifindex,
                 ifindex);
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
  mgr.endpoints[req.ifname] = ep;
  if (!WriteEndpointRecord(mgr)) {
    spdlog::warn("endpoints: cannot write {}; a restart will not adopt {}",
                 mgr.record_path, req.ifname);
  }
  spdlog::info("endpoint audit: attach {} (ifindex {}) ident {} zone {} "
               "via {} [{}] ({} attached, {} us)", req.ifname, ifindex,
               ident, *zone, TcModeName(ep.mode),
               hooks.empty() ? "" : hooks.front() +
                   (hooks.size() > 1 ? ", " + hooks.back() : ""),
               mgr.endpoints.size(), SinceUs(t0));
  return json{{"ok", true}, {"endpoint", req.ifname}, {"ifindex", ifindex},
              {"ident", ident}, {"zone", *zone}, {"attached", true},
              {"relabelled", false}, {"hooks", hooks},
              {"mode", TcModeName(ep.mode)},
              {"endpoints", mgr.endpoints.size()},
              {"elapsed_us", SinceUs(t0)}};
}

auto DetachEndpoint(EndpointMgr& mgr, EndpointIdentityMap* map,
                    const std::string& ifname) -> json {
  const auto t0 = std::chrono::steady_clock::now();
  auto it = mgr.endpoints.find(ifname);
  if (it == mgr.endpoints.end()) {
    return json{{"ok", true}, {"endpoint", ifname}, {"detached", false},
                {"endpoints", mgr.endpoints.size()},
                {"elapsed_us", SinceUs(t0)}};
  }
  const Endpoint ep = it->second;
  // Programs off first, identity last: the reverse of the attach, so no
  // packet of this interface is judged as world while it is policed.
  // An interface that no longer exists (the pod's veth went with it)
  // has nothing left to detach; the record and the entry still go.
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
    rows.push_back(json{{"endpoint", name}, {"ifindex", ep.ifindex},
                        {"ident", ep.ident}, {"zone", ep.zone},
                        {"mode", TcModeName(ep.mode)},
                        {"present", present}, {"hooks", hooks}});
  }
  json zones = json::array();
  for (const auto& z : bundle.endpoint_zones) zones.push_back(z);
  return json{{"endpoints", rows}, {"zones", zones},
              {"capacity", bundle.endpoint_map_max},
              {"mode", mgr.mode ? std::string(TcModeName(*mgr.mode))
                                : std::string("undecided")}};
}

auto RebindEndpoints(EndpointMgr& mgr, const ZoneBundleHandles& bundle,
                     EndpointIdentityMap* map) -> EndpointRebindReport {
  EndpointRebindReport report;
  std::vector<std::string> drop;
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
        UnbindEndpoint(mgr, ep);
        if (map != nullptr) map->Erase(ep.ifindex);
        give_up(bound.error());
        break;
      }
    }
    if (ok) ++report.moved;
  }
  for (const auto& name : drop) mgr.endpoints.erase(name);
  for (const auto& why : report.dropped) {
    spdlog::warn("endpoint audit: dropped {}", why);
  }
  WriteEndpointRecord(mgr);
  return report;
}

auto DetachAllEndpoints(EndpointMgr& mgr, EndpointIdentityMap* map) -> void {
  for (const auto& [name, ep] : mgr.endpoints) {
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
    rows.push_back(json{{"ifname", name}, {"ifindex", ep.ifindex},
                        {"ident", ep.ident}, {"zone", ep.zone},
                        {"mode", TcModeName(ep.mode)},
                        {"created_qdisc", ep.created_qdisc}});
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

auto EndpointStatus(const EndpointMgr& mgr) -> json {
  return json{{"attached", mgr.endpoints.size()},
              {"mode", mgr.mode ? std::string(TcModeName(*mgr.mode))
                                : std::string("undecided")}};
}

}  // namespace f
