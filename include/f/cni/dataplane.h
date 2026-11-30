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

#ifndef INCLUDE_F_CNI_DATAPLANE_H_
#define INCLUDE_F_CNI_DATAPLANE_H_

#include <expected>
#include <memory>
#include <optional>
#include <string>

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
  Ipv4 address = 0;
  Ipv4 gateway = 0;
  /// The node side's MAC: the gateway's permanent neighbour entry.
  MacText host_mac;
};

/// What CHECK reads back from inside the pod.
struct PodView {
  bool up = false;
  Ipv4 address = 0;
  /// The default route's gateway, or 0 when there is none.
  Ipv4 default_gateway = 0;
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

}  // namespace f::cni

#endif  // INCLUDE_F_CNI_DATAPLANE_H_
