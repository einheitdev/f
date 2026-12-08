/// @file console_listen.h
/// @brief Which address the console listens on when it is told
/// `--bind management`.
///
/// The console used to bind `0.0.0.0` and be reachable from the
/// internet, and then loopback and be reachable only through an SSH
/// tunnel. Neither is what an appliance is for. The rule here is the
/// firewall's own: the console listens where the box's policy admits
/// its port, and never on a zone the other zones leave through.
///
///  - A **management zone** is a zone whose `@xdp` block has an
///    `allow` naming the console's TCP port (`pkt.dst_port == 443`, or
///    the port in a list). That is what firstboot's generated policy
///    writes for every zone but the uplink, and what an operator
///    changes when they move management.
///  - A zone that another zone's block sends traffic to (`redirect to
///    <zone>`) is an **uplink**, and is never chosen, whatever it
///    admits: an operator who opens 443 on the uplink has opened a
///    port, and has not asked for the console's login page on the
///    internet. `--bind <address>` is how to ask for that.
///  - A policy with **no uplink at all** (every port in one zone: a
///    host firewall, a factory box nobody provisioned) has not said
///    which side is the outside, so no zone of it is a management
///    zone and the console is on loopback.
///  - The address is the first IPv4 address of the first interface,
///    in the policy's order, of the first management zone that has
///    one. With none, loopback.
///
/// One address, not all of them: the server binds one. A box with two
/// management zones is reached on the first, and `--bind` names
/// another.
///
/// Pure: the policy is text and the interfaces' addresses are handed
/// in.
#ifndef INCLUDE_ADAPTERS_FW_CONSOLE_LISTEN_H_
#define INCLUDE_ADAPTERS_FW_CONSOLE_LISTEN_H_

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace einheit::adapters::fw {

/// One zone of a policy, as far as listening goes.
struct ListenZone {
  std::string name;
  /// Its interfaces, in the order the policy lists them.
  std::vector<std::string> interfaces;
  /// Its block admits the console's port.
  bool admits = false;
  /// Another zone redirects to it.
  bool uplink = false;
};

/// Every `zone` a policy declares, in order, judged for `port`.
auto ListenZones(std::string_view policy, std::uint16_t port)
    -> std::vector<ListenZone>;

/// What `--bind management` resolves to.
struct ListenChoice {
  /// The address to bind; `127.0.0.1` when nothing else was found.
  std::string address = "127.0.0.1";
  /// The zone and interface it belongs to; empty for loopback.
  std::string zone;
  std::string interface;
  /// One sentence on why, for the log.
  std::string why;
};

/// Choose the address. `lan_allowed` false (the `console-lan` feature
/// is off) is loopback whatever the policy says.
/// @param addresses_of An interface's IPv4 addresses, as the kernel
///   has them now.
auto ChooseListen(
    std::string_view policy, std::uint16_t port, bool lan_allowed,
    const std::function<std::vector<std::string>(const std::string&)>&
        addresses_of) -> ListenChoice;

/// The kernel's IPv4 addresses of an interface (getifaddrs), without
/// link-local ones.
auto KernelAddressesOf(const std::string& interface)
    -> std::vector<std::string>;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_CONSOLE_LISTEN_H_
