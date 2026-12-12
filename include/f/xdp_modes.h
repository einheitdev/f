/// @file xdp_modes.h
/// @brief Which XDP mode each zone port must run in for its redirects
///        to arrive.
///
/// ## Why this exists
///
/// `redirect to <zone>` leaves through `bpf_redirect_map()` into the
/// destination zone's devmap. What the kernel does with that depends on
/// the mode the program runs in on the port the frame ARRIVED on:
///
/// - generic (SKB) ingress: the frame is an skb already, and the
///   devmap hands it to `dev_queue_xmit` of the target. Any target
///   device works.
/// - native (driver) ingress: the frame is an `xdp_frame`, and the
///   only way out is the target driver's `ndo_xdp_xmit`. A target
///   without one (on 6.3+, a device whose xdp features lack
///   `NETDEV_XDP_ACT_NDO_XMIT`) refuses it, and the frame is DROPPED:
///   no counter of ours, no log line, only the `xdp:xdp_redirect_err`
///   tracepoint. Many drivers also take redirected frames only while an
///   XDP program of their own runs in driver mode (ixgbe, i40e, mlx5),
///   so a target running generic XDP is no target either.
///
/// The ordinary home box is exactly that: an Intel or Mellanox LAN port
/// (native XDP) masquerading out of a Realtek r8169 WAN port (generic
/// only, no `ndo_xdp_xmit`). Every forwarded LAN frame was lost.
///
/// Handing such a frame to the stack (XDP_PASS) instead is no answer:
/// by then the frame may be source-translated, and the stack discards a
/// frame whose source is one of the box's own addresses as a martian
/// (the NO_NEIGH comment in the emitter's route helpers measured that).
/// So the port the frame arrives on runs generic XDP instead, and its
/// redirects take the path that works for every target. That is slower
/// than native and much faster than nothing.
///
/// Running generic makes that port a non-target in turn, so the rule is
/// a fixed point over the redirect graph: in the home box, both ports
/// end up generic.
///
/// ## Kernels without the feature query (before 6.3)
///
/// The netdev genetlink family, and with it the xdp features, arrived
/// in 6.3. Before it nothing says whether a driver has `ndo_xdp_xmit`.
/// The default there: a port is taken to accept redirected frames when
/// its own native attach succeeded, and not when it fell back to
/// generic. That is right for every driver without native XDP (the
/// r8169 case) and wrong only for a driver with native XDP and no
/// `ndo_xdp_xmit` (ixgbevf, thunderx nicvf, nfp), which on such a kernel
/// still drops. Making every redirecting port generic on old kernels
/// would cost every box with a capable NIC its line rate to guard
/// against that minority, so the gap is documented instead
/// (docs/FWL_V04_SPEC.md, beside the devmap's size). f's supported
/// floor is 6.6 (docs/install.md, "Hardware"), so this is the answer
/// only on a kernel it does not support.

#ifndef INCLUDE_F_XDP_MODES_H_
#define INCLUDE_F_XDP_MODES_H_

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace f {

/// `NETDEV_XDP_ACT_BASIC` and `NETDEV_XDP_ACT_NDO_XMIT` from
/// <linux/netdev.h>, spelled here so the planning compiles and is
/// tested without that header.
inline constexpr uint64_t kXdpActBasic = 1ULL << 0;
inline constexpr uint64_t kXdpActNdoXmit = 1ULL << 2;

/// What is known about one port's XDP abilities.
struct XdpPortCaps {
  int ifindex = 0;
  std::string ifname;
  /// ETHTOOL_GDRVINFO's driver name; "" when unreadable.
  std::string driver;
  /// The kernel answered the feature query (6.3+). When false,
  /// `features` means nothing.
  bool features_known = false;
  /// `NETDEV_XDP_ACT_*`.
  uint64_t features = 0;
  /// The program on this port runs (or will run) in native mode.
  bool native = false;
};

/// One zone program: the ports it is attached to and the zones it can
/// redirect into.
struct XdpZoneEdges {
  std::string zone;
  std::vector<int> ifindexes;
  std::vector<std::string> redirects_to;
};

/// Why one port must run generic XDP.
struct XdpGenericReason {
  /// The zone whose program runs on the port.
  std::string zone;
  /// The zone it redirects to, and the port there that cannot take a
  /// frame from native XDP.
  std::string dest_zone;
  int target_ifindex = 0;
  std::string target_ifname;
  std::string target_driver;
  /// True when the target lacks `ndo_xdp_xmit` (or native XDP), false
  /// when it is a port this plan itself made generic.
  bool target_lacks_xmit = true;
};

/// One zone port's XDP mode as loaded, for the log and `fctl status`.
struct XdpPortReport {
  int ifindex = 0;
  std::string ifname;
  std::string driver;
  std::string zone;
  bool generic = false;
  /// The driver refused the native attach: it has no native XDP. Kept
  /// across reloads, so that on a kernel without the feature query the
  /// next load can plan with it instead of finding it out again.
  bool native_refused = false;
  /// Why it runs generic; "" when it runs native.
  std::string reason;
};

/// Whether `port` accepts a frame redirected from native XDP, before
/// any port is made generic by the plan.
auto AcceptsNativeRedirect(const XdpPortCaps& port) -> bool;

/// The ports that must run generic XDP so that every redirect arrives,
/// and why. Only ports whose `native` is true appear: a port already
/// generic redirects through the stack's transmit path and needs
/// nothing. A port absent from `caps` is taken to accept redirects
/// (nothing known about it is nothing to act on).
auto PlanGenericPorts(const std::vector<XdpZoneEdges>& zones,
                      const std::map<int, XdpPortCaps>& caps)
    -> std::map<int, XdpGenericReason>;

/// The operator-facing sentence for one generic port: names the port,
/// its driver, the target port and its driver.
auto DescribeGenericReason(const XdpPortCaps& port,
                           const XdpGenericReason& why) -> std::string;

/// `fctl status`'s `xdp` section: whether the kernel reports XDP
/// features, and every zone port with its mode, driver and (when
/// generic) why.
auto XdpPortsJson(const std::vector<XdpPortReport>& ports,
                  bool features_known) -> nlohmann::json;

/// The reasons the ports of `zone` run generic XDP, for `show zones`.
auto XdpGenericReasons(const std::vector<XdpPortReport>& ports,
                       const std::string& zone) -> nlohmann::json;

}  // namespace f

#endif  // INCLUDE_F_XDP_MODES_H_
