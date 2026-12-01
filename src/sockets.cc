/// @file sockets.cc
/// @brief Socket-level Services: attaching the bundle's cgroup programs.

#include "f/sockets.h"
#include "f/observe.h"

#include <bpf/bpf.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <format>
#include <utility>

#include <spdlog/spdlog.h>

namespace f {

namespace {

#ifndef SO_NETNS_COOKIE
// <asm-generic/socket.h>, Linux 5.14.
constexpr int SO_NETNS_COOKIE = 71;
#endif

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

auto AttachTypeOf(SockHook hook) -> enum bpf_attach_type {
  return static_cast<enum bpf_attach_type>(SockAttachType(hook));
}

/// The kernel's cgroup attach API, no link: the attachment outlives fd.
class BpfCgroupKernel final : public CgroupKernel {
 public:
  auto Open(const std::string& path) -> int override {
    int fd = open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
  }
  auto Close(int cg_fd) -> void override {
    if (cg_fd >= 0) close(cg_fd);
  }
  auto Query(int cg_fd, SockHook hook)
      -> std::expected<std::vector<SockAttached>, int> override {
    uint32_t ids[64] = {};
    LIBBPF_OPTS(bpf_prog_query_opts, q);
    q.prog_ids = ids;
    q.count = 64;
    int err = bpf_prog_query_opts(cg_fd, AttachTypeOf(hook), &q);
    if (err) return std::unexpected(err);
    std::vector<SockAttached> out;
    for (uint32_t i = 0; i < q.count && i < 64; ++i) {
      out.push_back(SockAttached{ids[i], ProgName(ids[i])});
    }
    return out;
  }
  auto Attach(int cg_fd, SockHook hook, int prog_fd, uint32_t replace_id)
      -> int override {
    LIBBPF_OPTS(bpf_prog_attach_opts, a);
    a.flags = BPF_F_ALLOW_MULTI;
    int old_fd = -1;
    if (replace_id != 0) {
      old_fd = bpf_prog_get_fd_by_id(replace_id);
      if (old_fd < 0) return -errno;
      a.flags |= BPF_F_REPLACE;
      a.replace_fd = old_fd;
    }
    int err = bpf_prog_attach_opts(prog_fd, cg_fd, AttachTypeOf(hook), &a);
    if (old_fd >= 0) close(old_fd);
    return err;
  }
  auto AttachId(int cg_fd, SockHook hook, uint32_t prog_id,
                uint32_t replace_id) -> int override {
    int fd = bpf_prog_get_fd_by_id(prog_id);
    if (fd < 0) return -errno;
    int err = Attach(cg_fd, hook, fd, replace_id);
    close(fd);
    return err;
  }
  auto Detach(int cg_fd, SockHook hook, uint32_t id) -> int override {
    int fd = bpf_prog_get_fd_by_id(id);
    if (fd < 0) return -errno;
    int err = bpf_prog_detach2(fd, cg_fd, AttachTypeOf(hook));
    close(fd);
    return err;
  }
};

/// The cgroup, opened for one operation and closed when it is done.
class CgroupFd {
 public:
  CgroupFd(CgroupKernel& k, const std::string& path)
      : k_(k), fd_(k.Open(path)) {}
  ~CgroupFd() {
    if (fd_ >= 0) k_.Close(fd_);
  }
  CgroupFd(const CgroupFd&) = delete;
  auto operator=(const CgroupFd&) -> CgroupFd& = delete;
  auto get() const -> int { return fd_; }

 private:
  CgroupKernel& k_;
  int fd_;
};

/// What one hook held before an attach changed it, to put it back.
struct HookUndo {
  SockHook hook;
  /// The program `fd` replaced (0: it attached fresh).
  uint32_t replaced = 0;
  /// The program it put there.
  uint32_t ours = 0;
};

/// Put the hooks `undo` changed back: the replaced program into our
/// place, or ours off where there was none.
auto Undo(CgroupKernel& k, int cg_fd, const std::vector<HookUndo>& undo)
    -> void {
  for (const auto& u : undo) {
    if (u.replaced == 0) {
      k.Detach(cg_fd, u.hook, u.ours);
      continue;
    }
    if (k.AttachId(cg_fd, u.hook, u.replaced, u.ours) != 0) {
      spdlog::error("sockets: could not put program {} back on {}; the "
                    "node's sockets run the new bundle's", u.replaced,
                    SockHookName(u.hook));
    }
  }
}

}  // namespace

auto SockAttachType(SockHook hook) -> int {
  switch (hook) {
    case SockHook::kConnect4:
      return BPF_CGROUP_INET4_CONNECT;
    case SockHook::kSendmsg4:
      return BPF_CGROUP_UDP4_SENDMSG;
    case SockHook::kRecvmsg4:
      return BPF_CGROUP_UDP4_RECVMSG;
    case SockHook::kGetpeername4:
      return BPF_CGROUP_INET4_GETPEERNAME;
    case SockHook::kConnect6:
      return BPF_CGROUP_INET6_CONNECT;
    case SockHook::kSendmsg6:
      return BPF_CGROUP_UDP6_SENDMSG;
    case SockHook::kRecvmsg6:
      return BPF_CGROUP_UDP6_RECVMSG;
    case SockHook::kGetpeername6:
      return BPF_CGROUP_INET6_GETPEERNAME;
  }
  return -1;
}

auto IsFwlSockProgramName(std::string_view name) -> bool {
  return name.starts_with("fwl_sock_");
}

auto MakeCgroupKernel() -> std::unique_ptr<CgroupKernel> {
  return std::make_unique<BpfCgroupKernel>();
}

auto OwnNetnsCookie() -> std::optional<uint64_t> {
  int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (s < 0) return std::nullopt;
  uint64_t cookie = 0;
  socklen_t len = sizeof(cookie);
  int err = getsockopt(s, SOL_SOCKET, SO_NETNS_COOKIE, &cookie, &len);
  close(s);
  if (err != 0 || cookie == 0) return std::nullopt;
  return cookie;
}

auto WriteSockConfig(int fd, uint64_t netns_cookie) -> int {
  uint32_t key = 0;
  // struct fwl_sock_cfg { __u64 netns; } -- the emitter's layout.
  if (bpf_map_update_elem(fd, &key, &netns_cookie, BPF_ANY) != 0) {
    return -errno;
  }
  return 0;
}

auto SocketMgr::Kernel() const -> CgroupKernel& {
  if (!kernel) kernel = MakeCgroupKernel();
  return *kernel;
}

auto AttachSockets(SocketMgr& mgr, const ZoneBundleHandles& bundle)
    -> std::expected<void, std::string> {
  if (bundle.sock_programs.empty()) {
    DetachSockets(mgr);
    return {};
  }
  auto cookie = mgr.netns_cookie ? mgr.netns_cookie() : OwnNetnsCookie();
  if (!cookie) {
    return std::unexpected(
        "sockets: cannot read this network namespace's cookie "
        "(SO_NETNS_COOKIE needs Linux 5.14), so nothing could say whose "
        "sockets to translate");
  }
  int werr = mgr.write_config ? mgr.write_config(bundle.sock_cfg_fd, *cookie)
                              : WriteSockConfig(bundle.sock_cfg_fd, *cookie);
  if (werr != 0) {
    return std::unexpected(std::format(
        "sockets: writing the namespace cookie: {}", std::strerror(-werr)));
  }
  auto& k = mgr.Kernel();
  CgroupFd cg(k, mgr.cgroup_path);
  if (cg.get() < 0) {
    return std::unexpected(std::format(
        "sockets: cannot open the cgroup {}: {}", mgr.cgroup_path,
        std::strerror(-cg.get())));
  }
  // Every hook is asked first, so a foreign program on the last one
  // refuses the attach before anything changed.
  std::map<SockHook, std::vector<SockAttached>> now;
  for (const auto& p : bundle.sock_programs) {
    auto q = k.Query(cg.get(), p.hook);
    if (!q) {
      return std::unexpected(std::format(
          "sockets: cannot query {} on {}: {}", SockHookName(p.hook),
          mgr.cgroup_path, std::strerror(-q.error())));
    }
    for (const auto& a : *q) {
      if (!IsFwlSockProgramName(a.name)) {
        return std::unexpected(std::format(
            "sockets: {} on {} already runs '{}' (id {}), which is not "
            "f's; refusing to translate the node's sockets on top of "
            "another load balancer. Remove it first.",
            SockHookName(p.hook), mgr.cgroup_path,
            a.name.empty() ? "?" : a.name, a.id));
      }
    }
    now[p.hook] = *q;
  }
  std::vector<HookUndo> undo;
  for (const auto& p : bundle.sock_programs) {
    const auto& have = now[p.hook];
    bool already = false;
    for (const auto& a : have) already = already || a.id == p.prog_id;
    const uint32_t replaced =
        already || have.empty() ? 0 : have.front().id;
    if (!already) {
      int err = k.Attach(cg.get(), p.hook, p.prog_fd, replaced);
      if (err != 0) {
        Undo(k, cg.get(), undo);
        return std::unexpected(std::format(
            "sockets: attaching {} to {}: {}", SockHookName(p.hook),
            mgr.cgroup_path, std::strerror(-err)));
      }
      undo.push_back(HookUndo{p.hook, replaced, p.prog_id});
    }
    // Further copies of ours: a previous fd that attached without
    // replacing (or two that raced). One translation per connect.
    for (const auto& a : have) {
      if (a.id != p.prog_id && a.id != replaced) {
        k.Detach(cg.get(), p.hook, a.id);
      }
    }
    mgr.attached[p.hook] = p.prog_id;
  }
  // A hook this bundle has no program for (the IPv6 four, after a
  // bundle that had IPv6 Services) loses ours: a program left there
  // would translate with maps nothing writes any more.
  for (auto hook : kSockHooks) {
    if (now.contains(hook)) continue;
    auto q = k.Query(cg.get(), hook);
    if (!q) continue;
    for (const auto& a : *q) {
      if (IsFwlSockProgramName(a.name)) k.Detach(cg.get(), hook, a.id);
    }
    mgr.attached.erase(hook);
  }
  mgr.netns = *cookie;
  spdlog::info("sockets: zone '{}' translated for the sockets of {} "
               "(netns cookie {}), {} hook(s) changed", bundle.sock_zone,
               mgr.cgroup_path, *cookie, undo.size());
  return {};
}

auto DetachSockets(SocketMgr& mgr) -> void {
  auto& k = mgr.Kernel();
  CgroupFd cg(k, mgr.cgroup_path);
  mgr.attached.clear();
  if (cg.get() < 0) return;
  uint32_t removed = 0;
  for (auto hook : kSockHooks) {
    auto q = k.Query(cg.get(), hook);
    if (!q) continue;
    for (const auto& a : *q) {
      if (IsFwlSockProgramName(a.name) &&
          k.Detach(cg.get(), hook, a.id) == 0) {
        ++removed;
      }
    }
  }
  if (removed != 0) {
    spdlog::info("sockets: {} program(s) taken off {}", removed,
                 mgr.cgroup_path);
  }
}

auto SocketStatus(const SocketMgr& mgr, const ZoneBundleHandles& bundle)
    -> nlohmann::json {
  nlohmann::json j;
  j["declared"] = !bundle.sock_programs.empty();
  if (bundle.sock_programs.empty()) return j;
  j["zone"] = bundle.sock_zone;
  j["cgroup"] = mgr.cgroup_path;
  j["netns_cookie"] = mgr.netns;
  auto& k = mgr.Kernel();
  CgroupFd cg(k, mgr.cgroup_path);
  nlohmann::json hooks = nlohmann::json::object();
  bool all = cg.get() >= 0;
  for (const auto& p : bundle.sock_programs) {
    bool on = false;
    if (cg.get() >= 0) {
      if (auto q = k.Query(cg.get(), p.hook); q) {
        for (const auto& a : *q) on = on || a.id == p.prog_id;
      }
    }
    hooks[std::string(SockHookName(p.hook))] = on;
    all = all && on;
  }
  j["hooks"] = hooks;
  j["attached"] = all;
  // What the programs did: translations, selections, and the sockets of
  // other namespaces they left alone.
  if (bundle.sock_stats_fd >= 0) {
    j["stats"] = NameSlots(kSockStatNames,
                           ReadPerCpuSlots(bundle.sock_stats_fd));
  }
  return j;
}

}  // namespace f
