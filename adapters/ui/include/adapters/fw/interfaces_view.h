/// @file interfaces_view.h
/// @brief Network, Interfaces: what the kernel has, what `system.yaml`
/// says of it and where the policy filters it, as one row per port.
///
/// Three sources answer three different questions and the page keeps
/// them apart in every row: the kernel says what exists and whether its
/// link is up, the system configuration says what address `f` gives it
/// and which zone's services it carries, and the policy says in which
/// zone its packets are filtered. Where two of them disagree (an
/// address configured and not on the link, a port declared and absent)
/// the row says so instead of showing one of them.
///
/// Reading the kernel takes its roots as arguments, so a test hands it
/// a directory; everything after that is a function of its inputs.

#ifndef INCLUDE_ADAPTERS_FW_INTERFACES_VIEW_H_
#define INCLUDE_ADAPTERS_FW_INTERFACES_VIEW_H_

#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/policy_zones.h"

namespace einheit::adapters::fw {

/// One network device as the kernel has it.
struct KernelIface {
  std::string name;
  std::string mac;
  /// `up`, `down`, `unknown`, `lowerlayerdown`, ...
  std::string operstate;
  /// Mbit/s; 0 when the device reports none.
  int speed_mbps = 0;
  int mtu = 0;
  /// Administratively up (IFF_UP).
  bool admin_up = false;
  /// `port` for a device with hardware behind it, else the kernel's
  /// own word (`vlan`, `bridge`, `veth`, ...) or `virtual`.
  std::string kind;
  /// The device it rides on, for a VLAN sub-interface.
  std::string parent;
  /// 802.1Q id, for a VLAN sub-interface; 0 otherwise.
  int vlan = 0;
  /// Addresses with their prefix lengths, as `10.0.0.1/24`.
  std::vector<std::string> addresses;
};

/// Read every device under `sysfs_net` (normally `/sys/class/net`),
/// with VLAN ids from `proc_net` (normally `/proc/net`). Loopback is
/// left out. No addresses: see `AddAddresses`.
auto ReadKernelInterfaces(const std::string& sysfs_net = "/sys/class/net",
                          const std::string& proc_net = "/proc/net")
    -> std::vector<KernelIface>;

/// Fill in each device's addresses from the kernel (`getifaddrs`).
auto AddAddresses(std::vector<KernelIface>* ifaces) -> void;

/// The interfaces a default route leaves by, read from a
/// `/proc/net/route` text.
auto DefaultRouteInterfaces(std::string_view proc_net_route)
    -> std::vector<std::string>;

/// Which port carries the browser's session.
struct SessionPath {
  /// The interface, when it can be told.
  std::string iface;
  /// False when it cannot be told: the browser reaches the dashboard
  /// through something on the box itself (a tunnel, a proxy).
  bool known = false;
  /// The browser's address as the dashboard sees it.
  std::string remote;
  /// What to tell the admin, in a sentence.
  std::string words;
};

/// Find the interface whose network holds `remote_ip`.
auto SessionInterface(const std::string& remote_ip,
                      const std::vector<KernelIface>& ifaces) -> SessionPath;

/// What the page is built from.
struct InterfacesInput {
  std::vector<KernelIface> kernel;
  /// The system configuration (the caller's candidate, or the file).
  std::string system_text;
  /// The configuration as it runs, to mark what the candidate changes.
  std::string system_live;
  /// The policy's zones (the caller's candidate, or the policy).
  std::vector<PolicyZone> policy_zones;
  /// The policy's zones as they are loaded, to mark what moved.
  std::vector<PolicyZone> policy_live;
  /// fd's own zone list (opcode kGetZones' body), for what is attached.
  nlohmann::json fd_zones;
  /// Why `fd_zones` is not there, in fd's or the console's words;
  /// empty when fd answered. With it set no port has an attach word,
  /// and the page says that nobody could ask, not that nothing is
  /// attached.
  std::string fd_why;
  std::vector<std::string> default_route;
  SessionPath session;
  /// Rules per policy zone, for the zone picker.
  nlohmann::json rule_counts;
};

/// `{rows: [...], zones: [...], sys_zones: [...], counts: {...},
/// system: {parses, addressing, ...}}`. Rows come grouped: a VLAN
/// sub-interface follows the port it rides on and names it in
/// `parent`.
auto InterfacesView(const InterfacesInput& in) -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_INTERFACES_VIEW_H_
