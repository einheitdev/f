/// @file sockets.h
/// @brief Socket-level Services: the bundle's cgroup programs, attached.
///
/// A ClusterIP is translated per packet at the veth of the pod that
/// sends to it (f/endpoints.h, docs/FWL_V04_SPEC.md § Services). The
/// node's own processes and hostNetwork pods have no veth: their
/// packets leave through the stack and the uplink and never meet that
/// translation. `endpoints <zone> { services = <table> sockets = host }`
/// compiles a fourth kind of object, `fwl_sock.bpf.o`, whose cgroup
/// programs translate the zone's frontends at the socket instead:
///
///   * `connect4` / `sendmsg4` rewrite a frontend to one of its backends
///     before the kernel routes anything, choosing it with the per-packet
///     path's own selection over the same pinned maps;
///   * `recvmsg4` / `getpeername4` give the application the frontend
///     back;
///   * with IPv6 Services (`services6`), `connect6` / `sendmsg6` /
///     `recvmsg6` / `getpeername6` do the same for IPv6 sockets.
///
/// `fd` attaches the four to one cgroup v2 directory -- the node's root,
/// `sockets.cgroup` in fd.yaml -- so every process beneath it is
/// covered. Only sockets in the network namespace `fd` itself runs in
/// are translated: `fd` writes that namespace's cookie into the
/// object's `fwl_sock_cfg` before the programs go on, and a pod's
/// socket, in the pod's namespace, is left to the pod's veth.
///
/// **The hook.** `bpf_prog_attach` with BPF_F_ALLOW_MULTI and no link,
/// so -- like the endpoints' tc programs -- the attachment outlives the
/// process: under `on_stop: keep` and across a crash the node's sockets
/// stay translated, and the next `fd` replaces its predecessor's
/// programs atomically (BPF_F_REPLACE), as a reload does. There is no
/// record: what is attached is asked of the kernel, and a program is
/// `fd`'s by its name (`fwl_sock_*`).
///
/// **Whose program.** Another program on one of these hooks of the same
/// cgroup -- another CNI's socket load balancer -- would translate the
/// same connect before or after ours, so the attach is refused, naming
/// it, as an endpoint's is.

#ifndef INCLUDE_F_SOCKETS_H_
#define INCLUDE_F_SOCKETS_H_

#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/bpf_loader.h"

namespace f {

/// The cgroup `fd` attaches to when fd.yaml names none.
inline constexpr std::string_view kDefaultSocketCgroup = "/sys/fs/cgroup";

/// Every socket hook, in attach order. A bundle without IPv6 Services
/// has programs for the first four only; the IPv6 four are still swept
/// of `fd`'s programs when it detaches, or when it attaches such a
/// bundle after one that had them.
inline constexpr SockHook kSockHooks[] = {
    SockHook::kConnect4, SockHook::kSendmsg4,    SockHook::kRecvmsg4,
    SockHook::kGetpeername4, SockHook::kConnect6, SockHook::kSendmsg6,
    SockHook::kRecvmsg6, SockHook::kGetpeername6};

/// The kernel's attach type for a hook (BPF_CGROUP_INET4_CONNECT, ...).
auto SockAttachType(SockHook hook) -> int;

/// Whether a program name is one of the socket object's (`fwl_sock_*`).
auto IsFwlSockProgramName(std::string_view name) -> bool;

/// One program on a cgroup hook, as the kernel reports it.
struct SockAttached {
  uint32_t id = 0;
  std::string name;
};

/// The kernel operations on a cgroup's socket hooks, behind an interface
/// so the lifecycle is testable without root. MakeCgroupKernel is the
/// real one.
class CgroupKernel {
 public:
  virtual ~CgroupKernel() = default;
  /// Open the cgroup directory: an fd, or a negative errno.
  virtual auto Open(const std::string& path) -> int = 0;
  /// Close what Open returned.
  virtual auto Close(int cg_fd) -> void = 0;
  /// The programs on `hook` of the cgroup itself (not inherited).
  virtual auto Query(int cg_fd, SockHook hook)
      -> std::expected<std::vector<SockAttached>, int> = 0;
  /// Attach `prog_fd` (BPF_F_ALLOW_MULTI); with `replace_id` nonzero,
  /// in that program's place in one step (BPF_F_REPLACE). 0 or -errno.
  virtual auto Attach(int cg_fd, SockHook hook, int prog_fd,
                      uint32_t replace_id) -> int = 0;
  /// Attach as Attach does, the program named by its kernel id: how an
  /// attach that failed half way puts back what it replaced.
  virtual auto AttachId(int cg_fd, SockHook hook, uint32_t prog_id,
                        uint32_t replace_id) -> int = 0;
  /// Detach the program with kernel id `id`. 0 or a negative errno.
  virtual auto Detach(int cg_fd, SockHook hook, uint32_t id) -> int = 0;
};

/// `bpf_prog_attach` / `bpf_prog_query` / `bpf_prog_detach2` on a cgroup.
auto MakeCgroupKernel() -> std::unique_ptr<CgroupKernel>;

/// The cookie of the network namespace this process runs in
/// (SO_NETNS_COOKIE, Linux 5.14), or nullopt.
auto OwnNetnsCookie() -> std::optional<uint64_t>;

/// Write the namespace cookie into slot 0 of the socket object's
/// configuration map `fd`. 0 or a negative errno.
auto WriteSockConfig(int fd, uint64_t netns_cookie) -> int;

/// The socket programs' attachment and how to reach the kernel.
struct SocketMgr {
  /// The cgroup v2 directory the programs go on.
  std::string cgroup_path{kDefaultSocketCgroup};
  /// Injected for the tests; MakeCgroupKernel otherwise. Mutable because
  /// Kernel() makes it on first use, which a status read may be.
  mutable std::unique_ptr<CgroupKernel> kernel;
  /// Injected for the tests; OwnNetnsCookie otherwise.
  std::function<std::optional<uint64_t>()> netns_cookie;
  /// Injected for the tests; WriteSockConfig otherwise.
  std::function<int(int fd, uint64_t cookie)> write_config;
  /// Kernel id of `fd`'s program on each hook after the last attach.
  std::map<SockHook, uint32_t> attached;
  /// The namespace cookie written at the last attach.
  uint64_t netns = 0;

  /// The kernel, made on first use.
  auto Kernel() const -> CgroupKernel&;
};

/// Put `bundle`'s socket programs on the cgroup: the namespace cookie
/// into the object's configuration map first, then on each hook an
/// atomic replace of `fd`'s program there (a previous bundle's, or a
/// previous `fd`'s), or an attach where there is none, and any further
/// copy of ours taken off. All or nothing: a refusal on a later hook
/// puts back what the earlier ones had. A bundle with no socket object
/// takes `fd`'s programs off instead (DetachSockets). An error names
/// what refused.
auto AttachSockets(SocketMgr& mgr, const ZoneBundleHandles& bundle)
    -> std::expected<void, std::string>;

/// Take every `fwl_sock_*` program off the cgroup's socket hooks: a
/// clean stop under `on_stop: detach`, an uninstall, a bundle with none.
auto DetachSockets(SocketMgr& mgr) -> void;

/// The `sockets` section of `fctl status`: the cgroup, the zone, and on
/// each hook whether the running bundle's program is on it right now,
/// asked of the kernel.
auto SocketStatus(const SocketMgr& mgr, const ZoneBundleHandles& bundle)
    -> nlohmann::json;

}  // namespace f

#endif  // INCLUDE_F_SOCKETS_H_
