/// @file dataplane.h
/// @brief What f-cni does to the kernel: a veth, the pod side's
/// addressing, the node's route to the pod.
///
/// Behind an interface so the plugin's verbs -- ordering, idempotence,
/// cleanup on failure -- are testable without root against a fake
/// (`tests/test_cni_plugin.cc`); `MakeLinuxDataplane` is rtnetlink and
/// setns(2), exercised as root in network namespaces by
/// `tests/system/test_cni.py`.
///
/// **The pod's addressing** (docs/kubernetes.md, "Addressing"): the pod
/// gets its address as a /32 on `eth0`, and two routes -- the gateway
/// `169.254.1.1` as a link route on `eth0`, and the default via it --
/// plus a PERMANENT neighbour entry mapping the gateway to the MAC of
/// the node's side of the veth. The gateway is an address that exists
/// nowhere: nothing answers ARP for it, and nothing has to, because
/// the pod never asks. Every frame the pod sends is addressed to the
/// node's veth and is routed (or delivered by the datapath) from
/// there. This is Cilium's arrangement; Calico's is the same gateway
/// answered by proxy ARP instead, which needs a sysctl per veth on the
/// node. The node reaches the pod through a /32 route on the veth,
/// which `fd`'s delivery does not need (IV-A3) but everything the
/// host stack routes -- traffic from the node, from other nodes and
/// through kube-proxy -- does.
///
/// **IPv6**, on a dual-stack or IPv6-only node, is the same
/// arrangement: the pod's address as a /128 (no duplicate-address
/// detection: IPAM made it unique), the gateway `fe80::1` as a link
/// route, the default via it, and a permanent neighbour entry for it.
/// The node's /128 route to the pod comes with a permanent neighbour
/// entry for the pod's address too, so neither side ever sends
/// neighbour discovery across the veth: nothing the pod's policy might
/// isolate stands between the node and its pod. An IPv6-only node's
/// pod has the IPv6 half alone: no IPv4 address, gateway, route or
/// neighbour entry, and no /32 on the node.
///
/// **No IPv6**, on an IPv4-only node (or with `ipv6: "0"`): IPv6 is
/// turned off on both ends of the veth (`disable_ipv6`), before the
/// pod's end comes up and so before the pair has a carrier. Neither
/// end gets a link-local address, so nothing crosses the veth that the
/// pod's IPv4-only policy would drop as noise: no duplicate-address
/// detection, multicast listener report or router solicitation. This
/// is what Calico's plugin does.

#ifndef INCLUDE_F_CNI_DATAPLANE_H_
#define INCLUDE_F_CNI_DATAPLANE_H_

#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "f/cni/spec.h"

namespace f::cni {

/// One veth pair to make.
struct VethSpec {
  /// The node's side, in the node's namespace.
  std::string host_ifname;
  /// The pod's side, created directly inside `netns` under this name.
  std::string pod_ifname;
  /// The pod's network namespace (a path, e.g. /var/run/netns/cni-...).
  std::string netns;
  int mtu = 1500;
};

/// The pod side's configuration.
struct PodAddressing {
  /// The pod's IPv4 address; none on an IPv6-only node, which then
  /// gets no IPv4 gateway, route or neighbour entry either.
  std::optional<Ipv4> address;
  Ipv4 gateway = 0;
  /// The node side's MAC: the gateway's permanent neighbour entry.
  MacText host_mac;
  /// The pod's IPv6 address, on a dual-stack or IPv6-only node, and its
  /// gateway.
  std::optional<Ipv6> address6;
  Ipv6 gateway6{};
};

/// What CHECK reads back from inside the pod.
struct PodView {
  bool up = false;
  Ipv4 address = 0;
  /// The default route's gateway, or 0 when there is none.
  Ipv4 default_gateway = 0;
  /// The global IPv6 addresses on the interface (not link-local).
  std::vector<Ipv6> addresses6;
  /// The IPv6 default route's gateway, if there is one.
  std::optional<Ipv6> default_gateway6;
};

/// The kernel operations of the plugin.
class Dataplane {
 public:
  virtual ~Dataplane() = default;
  /// Whether `netns` names a network namespace that exists.
  virtual auto NetnsExists(const std::string& netns) -> bool = 0;
  /// Whether `ifname` exists in the node's namespace.
  virtual auto LinkExists(const std::string& ifname) -> bool = 0;
  /// Create the pair, the pod side inside its namespace, and bring the
  /// node side up. The node side's MAC.
  virtual auto CreateVeth(const VethSpec& spec)
      -> std::expected<MacText, std::string> = 0;
  /// Inside `netns`: loopback and `ifname` up, the address, the two
  /// routes and the gateway's neighbour entry. The pod side's MAC.
  virtual auto ConfigurePod(const std::string& netns,
                            const std::string& ifname,
                            const PodAddressing& addressing)
      -> std::expected<MacText, std::string> = 0;
  /// The node's /32 route to the pod through `host_ifname`, replacing
  /// any route a previous pod with the address left.
  virtual auto AddHostRoute(const std::string& host_ifname, Ipv4 address)
      -> std::expected<void, std::string> = 0;
  /// The node's /128 route to the pod's IPv6 address through
  /// `host_ifname`, and a permanent neighbour entry mapping it to the
  /// pod's MAC; IPv6 on `host_ifname` is enabled first.
  virtual auto AddHostRoute6(const std::string& host_ifname,
                             const Ipv6& address, const MacText& pod_mac)
      -> std::expected<void, std::string> = 0;
  /// Turn IPv6 off on `ifname`: inside `netns`, or in the node's
  /// namespace when `netns` is empty. Nothing but that interface is
  /// touched. False, and nothing done, when the kernel has no IPv6 at
  /// all (`/proc/sys/net/ipv6` is missing).
  virtual auto DisableIpv6(const std::string& netns,
                           const std::string& ifname)
      -> std::expected<bool, std::string> = 0;
  /// Delete a link in the node's namespace (the peer goes with it).
  /// False when there was none.
  virtual auto DeleteLink(const std::string& ifname)
      -> std::expected<bool, std::string> = 0;
  /// Read `ifname` inside `netns` back, for CHECK.
  virtual auto InspectPod(const std::string& netns, const std::string& ifname)
      -> std::expected<PodView, std::string> = 0;
};

/// rtnetlink and setns(2). Needs CAP_NET_ADMIN and CAP_SYS_ADMIN (for
/// setns), which a CNI plugin run by the container runtime has.
auto MakeLinuxDataplane() -> std::unique_ptr<Dataplane>;

/// `DisableIpv6`'s write, against `proc_sys` (`/proc/sys`, or a tree of
/// its shape in a test) as the calling thread's namespace sees it:
/// `1` into `net/ipv6/conf/<ifname>/disable_ipv6`. False when
/// `net/ipv6` is missing; an error for a name that is not an
/// interface's or a file that cannot be written.
auto WriteDisableIpv6(const std::string& proc_sys, const std::string& ifname)
    -> std::expected<bool, std::string>;

}  // namespace f::cni

#endif  // INCLUDE_F_CNI_DATAPLANE_H_
