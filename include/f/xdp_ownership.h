/// @file xdp_ownership.h
/// @brief Which XDP program on a port is fd's own: taking it off at a
///        stop, and finding it again after a stop that did not.
///
/// ## Why this exists
///
/// fd keeps a record of every program it attaches, pinned at
/// `<pin_root>/attached/xdp-<ifindex>` (f/bpf_loader.h). fd.service
/// gives fd no CAP_SYS_ADMIN, so the record is the only way the next fd
/// can tell its own leftover from somebody else's program: without it
/// the name reads as '?' and the start refuses the port.
///
/// The stop detached each port with no mode flag. On a driver with
/// native XDP (virtio_net, ixgbe, i40e, mlx5, veth) the kernel takes
/// that to mean the driver-mode slot, finds it empty when the program
/// runs in generic mode, and returns success having done nothing. fd
/// then removed the record. The program stayed on the port, with no
/// fd behind it and no record saying whose it was, and every later
/// start refused the port until somebody ran `ip link set dev X
/// xdpgeneric off` by hand. Measured on a KVM guest whose LAN port runs
/// generic: `systemctl restart fd` was enough.
///
/// So a detach here names the mode the program runs in and the program
/// it expects to find (XDP_FLAGS_REPLACE), asks the kernel afterwards
/// whether the port still runs it, and only then lets the record go.
///
/// ## Reclaiming a leftover
///
/// A box upgraded from a version with that stop still gets the leftover
/// from the old fd's stop: the new fd has to start with it on the port.
/// `fwd reclaim-xdp` runs before fd with full privileges (fd.service's
/// `ExecStartPre=+`), reads the program on each of the bundle's zone
/// ports, and records it as fd's when two things hold:
///
/// - its name is one fwl emits (`IsFwlXdpProgramName`), and
/// - it uses a map pinned in fd's own pin root (conntrack, the zone's
///   counters): a program loaded by anything else does not reference
///   fd's pinned maps unless it was built to share them.
///
/// The name alone is not enough evidence to replace a program: it is a
/// string anyone can choose. The pinned maps are fd's own files. The
/// start then adopts it exactly as it adopts the program of an fd that
/// was killed.

#ifndef INCLUDE_F_XDP_OWNERSHIP_H_
#define INCLUDE_F_XDP_OWNERSHIP_H_

#include <cstdint>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace f {

/// The program ids in each XDP slot of one port; 0 is an empty slot.
/// The kernel never holds a native and a generic program at once, but
/// an offloaded one may sit beside either.
struct XdpPortSlots {
  uint32_t drv_id = 0;
  uint32_t skb_id = 0;
  uint32_t hw_id = 0;

  /// Whether any slot runs `id` (never true for 0).
  auto Runs(uint32_t id) const -> bool {
    return id != 0 && (drv_id == id || skb_id == id || hw_id == id);
  }
  /// Whether any slot runs anything.
  auto Any() const -> bool { return drv_id || skb_id || hw_id; }
};

/// The kernel calls a detach needs, so the decision is tested without
/// one.
class XdpPortKernel {
 public:
  virtual ~XdpPortKernel() = default;
  /// What runs on `ifindex` now.
  virtual auto Slots(int ifindex) -> XdpPortSlots = 0;
  /// Detach from `ifindex`'s `mode` slot (an XDP_FLAGS_*_MODE flag),
  /// only if it still runs the program open as `expected_fd`. 0 or a
  /// negative errno.
  virtual auto Detach(int ifindex, uint32_t mode, int expected_fd)
      -> int = 0;
};

/// The kernel's own, through libbpf.
auto KernelXdpPorts() -> XdpPortKernel&;

/// How a detach of fd's program from one port ended.
enum class XdpDetachOutcome : uint8_t {
  /// It ran there, and the kernel confirms it no longer does.
  kDetached,
  /// Nothing of fd's ran there: the port is bare.
  kAlreadyGone,
  /// The port runs a program that is not the one fd attached; it is
  /// left alone.
  kNotOurs,
  /// It still runs there after the detach.
  kFailed,
};

/// The outcome and, for kNotOurs and kFailed, what to say.
struct XdpDetachResult {
  XdpDetachOutcome outcome = XdpDetachOutcome::kFailed;
  std::string detail;
};

/// Take fd's program `our_id` (open as `our_fd`) off `ifindex`, in the
/// slot it runs in, and confirm it is gone.
auto DetachOwnXdp(XdpPortKernel& kernel, int ifindex, uint32_t our_id,
                  int our_fd) -> XdpDetachResult;

/// Whether the record of what fd attached to a port may be removed
/// after `outcome`: only when the port is known not to run fd's
/// program. A failed detach keeps it, so that the next fd adopts what
/// is still there instead of refusing it as somebody else's.
auto MayForgetAttachedXdp(XdpDetachOutcome outcome) -> bool;

/// The kernel id of the program open as `prog_fd`; 0 when unreadable.
/// fd may always ask about a program it holds open.
auto ProgramIdOf(int prog_fd) -> uint32_t;

/// The `ip link` command that takes the program off a port in the mode
/// it runs in. Plain `xdp off` reaches only the driver slot on a NIC
/// with native XDP, and leaves a generic program where it is.
auto XdpOffCommand(std::string_view ifname, uint32_t mode) -> std::string;

/// One program found on a zone port by `fwd reclaim-xdp`.
struct XdpLeftover {
  int ifindex = 0;
  std::string ifname;
  uint32_t prog_id = 0;
  std::string name;
  /// The maps the program uses.
  std::vector<uint32_t> map_ids;
  /// fd's record for the port already pins this program.
  bool recorded = false;
};

/// Why `leftover` is not to be recorded as fd's, or "" when it is:
/// unrecorded, named as fwl names its programs, and using a map pinned
/// in fd's pin root (`pinned_map_ids`).
auto LeftoverRefusal(const XdpLeftover& leftover,
                     const std::set<uint32_t>& pinned_map_ids)
    -> std::string;

/// The `map_id:` of a /proc/<pid>/fdinfo/<fd> text; 0 when it has none
/// (the descriptor is not a map).
auto FdinfoMapId(std::string_view fdinfo) -> uint32_t;

/// The ids of every map pinned under `pin_root`, the record directory
/// left out.
auto PinnedMapIds(const std::string& pin_root) -> std::set<uint32_t>;

/// What `fwd reclaim-xdp` did.
struct ReclaimReport {
  /// Ports whose leftover program is now recorded as fd's.
  std::vector<std::string> reclaimed;
  /// Ports with a program that stays unrecorded, and why.
  std::vector<std::string> left;
};

/// Record the leftover fd programs on the zone ports of the bundles in
/// `bundle_dirs` (current and last-known-good), so that the start
/// adopts them. Needs CAP_SYS_ADMIN to read a program by its id; best
/// effort, never detaches anything.
auto ReclaimLeftoverXdp(const std::string& pin_root,
                        const std::vector<std::string>& bundle_dirs)
    -> ReclaimReport;

}  // namespace f

#endif  // INCLUDE_F_XDP_OWNERSHIP_H_
