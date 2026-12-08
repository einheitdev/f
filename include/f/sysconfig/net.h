/// @file net.h
/// @brief Small IPv4 helpers used by system config validation.
///
/// Deliberately narrow: parsing an address, parsing a CIDR, and asking
/// whether two prefixes overlap. Nothing here knows about zones.

#ifndef INCLUDE_F_SYSCONFIG_NET_H_
#define INCLUDE_F_SYSCONFIG_NET_H_

#include <array>
#include <cstdint>
#include <optional>
#include <string>

namespace f::sysconfig {

/// An IPv4 prefix in host byte order.
struct Prefix4 {
  std::uint32_t addr = 0;
  /// Prefix length, 0..32.
  int bits = 0;

  /// The network address (host bits cleared).
  auto Network() const -> std::uint32_t;
  /// The broadcast address (host bits set).
  auto Broadcast() const -> std::uint32_t;
  /// Dotted-quad netmask, e.g. "255.255.255.0".
  auto Netmask() const -> std::string;
  /// True when `a` falls inside this prefix.
  auto Contains(std::uint32_t a) const -> bool;
};

/// Parse a dotted-quad IPv4 address. Rejects anything that is not
/// exactly four decimal octets — `inet_aton`'s octal and short forms
/// are a config-file footgun, not a feature.
auto ParseIpv4(const std::string& s) -> std::optional<std::uint32_t>;

/// Parse "a.b.c.d/len".
auto ParseCidr4(const std::string& s) -> std::optional<Prefix4>;

/// Render an address as dotted quad.
auto FormatIpv4(std::uint32_t a) -> std::string;

/// True when the two prefixes share any address.
auto PrefixesOverlap(const Prefix4& a, const Prefix4& b) -> bool;

/// Why an address cannot be a port's default gateway.
struct GatewayRefusal {
  /// What is wrong, naming the gateway and the port's address.
  std::string message;
  /// What to do about it. May be empty.
  std::string hint;
};

/// Whether `gateway` can be the default gateway of a port whose own
/// address is `address` (a CIDR, as `interfaces.<name>.address`).
///
/// A next hop has to be a neighbour: an IPv4 address inside the
/// port's own subnet that is not the port itself, and on a subnet
/// with a network and a broadcast address (a /30 or wider) neither of
/// those. The kernel refuses the first case (`Nexthop has invalid
/// gateway`) and accepts the others as a route that carries nothing.
///
/// @param iface The port's name, for the message.
/// @param address The port's static IPv4 address with its prefix.
/// @param gateway The proposed next hop.
/// @returns nullopt when it can, else why not.
auto CheckGateway(const std::string& iface, const std::string& address,
                  const std::string& gateway)
    -> std::optional<GatewayRefusal>;

/// An IPv6 prefix: the 16 address bytes plus a length.
struct Prefix6 {
  std::array<std::uint8_t, 16> addr{};
  /// Prefix length, 0..128.
  int bits = 0;

  /// The network address with the host bits cleared, rendered in
  /// compressed form, e.g. "fd00:10:10::".
  auto NetworkString() const -> std::string;
};

/// Parse "<v6 address>/<len>". Rejects a bare address: a prefix
/// without a length is a prefix somebody has to guess at, and this
/// one is handed to clients.
auto ParseCidr6(const std::string& s) -> std::optional<Prefix6>;

/// Parse a duration like "12h", "30m", "600s", "600" into seconds.
auto ParseSeconds(const std::string& s) -> std::optional<std::uint32_t>;

/// True when `s` looks like a MAC address (six colon-separated hex
/// octets). Case-insensitive.
auto IsMacAddress(const std::string& s) -> bool;

/// True when `s` is one DNS label as a host carries it: letters,
/// digits and `-`, not starting or ending with `-`, at most 63 long.
auto IsHostLabel(const std::string& s) -> bool;

/// True when `s` can be a DHCP client's name: what dnsmasq itself
/// takes for one, which is a host label that may also hold `_`
/// (devices in the field are called `my_printer`), starting with a
/// letter or a digit, at most 63 long.
auto IsDhcpHostname(const std::string& s) -> bool;

/// True when `s` is a domain name: host labels joined by dots, at
/// most 253 long. A trailing dot is not accepted.
auto IsDomainName(const std::string& s) -> bool;

/// True when `s` can be the value of a DHCP option set by number:
/// not empty, printable ASCII, and none of `"`, `\` and `#`, which
/// would end the quoting or the line in a file it is written to.
auto IsDhcpOptionValue(const std::string& s) -> bool;

/// Lowercase a MAC address so two spellings of the same hardware
/// identity compare equal.
auto NormalizeMac(const std::string& s) -> std::string;

}  // namespace f::sysconfig

#endif  // INCLUDE_F_SYSCONFIG_NET_H_
