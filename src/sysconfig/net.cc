/// @file net.cc
/// @brief IPv4 helpers for system config validation.

#include "f/sysconfig/net.h"

#include <arpa/inet.h>

#include <array>
#include <cctype>
#include <cstdlib>
#include <format>
#include <string>
#include <vector>

namespace f::sysconfig {
namespace {

auto Split(const std::string& s, char sep)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  std::string cur;
  for (char c : s) {
    if (c == sep) {
      out.push_back(cur);
      cur.clear();
    } else {
      cur.push_back(c);
    }
  }
  out.push_back(cur);
  return out;
}

/// Parse a bare unsigned decimal. Rejects empty, signs, whitespace and
/// leading zeros beyond a single "0" so "010" is never octal-adjacent.
auto ParseDecimal(const std::string& s, long max)
    -> std::optional<long> {
  if (s.empty() || s.size() > 10) return std::nullopt;
  for (char c : s) {
    if (!std::isdigit(static_cast<unsigned char>(c))) {
      return std::nullopt;
    }
  }
  if (s.size() > 1 && s[0] == '0') return std::nullopt;
  long v = std::strtol(s.c_str(), nullptr, 10);
  if (v < 0 || v > max) return std::nullopt;
  return v;
}

}  // namespace

auto Prefix4::Network() const -> std::uint32_t {
  if (bits <= 0) return 0;
  if (bits >= 32) return addr;
  return addr & (0xFFFFFFFFu << (32 - bits));
}

auto Prefix4::Broadcast() const -> std::uint32_t {
  if (bits <= 0) return 0xFFFFFFFFu;
  if (bits >= 32) return addr;
  return Network() | (0xFFFFFFFFu >> bits);
}

auto Prefix4::Netmask() const -> std::string {
  std::uint32_t m =
      bits <= 0 ? 0u
                : (bits >= 32 ? 0xFFFFFFFFu
                              : (0xFFFFFFFFu << (32 - bits)));
  return FormatIpv4(m);
}

auto Prefix4::Contains(std::uint32_t a) const -> bool {
  return a >= Network() && a <= Broadcast();
}

auto ParseIpv4(const std::string& s) -> std::optional<std::uint32_t> {
  auto parts = Split(s, '.');
  if (parts.size() != 4) return std::nullopt;
  std::uint32_t v = 0;
  for (const auto& p : parts) {
    auto octet = ParseDecimal(p, 255);
    if (!octet) return std::nullopt;
    v = (v << 8) | static_cast<std::uint32_t>(*octet);
  }
  return v;
}

auto ParseCidr4(const std::string& s) -> std::optional<Prefix4> {
  auto slash = s.find('/');
  if (slash == std::string::npos) return std::nullopt;
  auto addr = ParseIpv4(s.substr(0, slash));
  if (!addr) return std::nullopt;
  auto bits = ParseDecimal(s.substr(slash + 1), 32);
  if (!bits) return std::nullopt;
  return Prefix4{*addr, static_cast<int>(*bits)};
}

auto FormatIpv4(std::uint32_t a) -> std::string {
  return std::format("{}.{}.{}.{}", (a >> 24) & 0xFF,
                     (a >> 16) & 0xFF, (a >> 8) & 0xFF, a & 0xFF);
}

auto PrefixesOverlap(const Prefix4& a, const Prefix4& b) -> bool {
  return a.Network() <= b.Broadcast() &&
         b.Network() <= a.Broadcast();
}

auto CheckGateway(const std::string& iface, const std::string& address,
                  const std::string& gateway)
    -> std::optional<GatewayRefusal> {
  if (gateway.find(':') != std::string::npos) {
    return GatewayRefusal{
        std::format("interface '{}': gateway '{}' is an IPv6 address, "
                    "and a port's gateway is its IPv4 default route",
                    iface, gateway),
        std::format("an IPv6 default route is `set route ::/0 via {} "
                    "interface {}`",
                    gateway, iface)};
  }
  const auto gw = ParseIpv4(gateway);
  if (!gw) {
    return GatewayRefusal{
        std::format("interface '{}': gateway '{}' is not an IPv4 "
                    "address",
                    iface, gateway),
        ""};
  }
  const auto pfx = ParseCidr4(address);
  // A malformed address is SC010's to say, once.
  if (!pfx) return std::nullopt;
  if (!pfx->Contains(*gw)) {
    return GatewayRefusal{
        std::format("interface '{}': gateway {} is outside its own "
                    "subnet {}",
                    iface, gateway, address),
        "the next hop has to be reachable on the wire"};
  }
  if (*gw == pfx->addr) {
    return GatewayRefusal{
        std::format("interface '{}': gateway {} is the interface's "
                    "own address",
                    iface, gateway),
        "the gateway is the router at the other end of the wire"};
  }
  if (pfx->bits <= 30 &&
      (*gw == pfx->Network() || *gw == pfx->Broadcast())) {
    return GatewayRefusal{
        std::format("interface '{}': gateway {} is the {} address of "
                    "{}, which no router holds",
                    iface, gateway,
                    *gw == pfx->Network() ? "network" : "broadcast",
                    address),
        ""};
  }
  return std::nullopt;
}

auto ParseSeconds(const std::string& s)
    -> std::optional<std::uint32_t> {
  if (s.empty()) return std::nullopt;
  std::size_t i = 0;
  while (i < s.size() &&
         std::isdigit(static_cast<unsigned char>(s[i]))) {
    i++;
  }
  if (i == 0) return std::nullopt;
  auto n = ParseDecimal(s.substr(0, i), 4'000'000'000L);
  if (!n) return std::nullopt;
  auto unit = s.substr(i);
  long mult = 1;
  if (unit.empty() || unit == "s") {
    mult = 1;
  } else if (unit == "m") {
    mult = 60;
  } else if (unit == "h") {
    mult = 3600;
  } else if (unit == "d") {
    mult = 86400;
  } else {
    return std::nullopt;
  }
  long total = *n * mult;
  if (total <= 0 || total > 4'000'000'000L) return std::nullopt;
  return static_cast<std::uint32_t>(total);
}

auto IsHostLabel(const std::string& s) -> bool {
  if (s.empty() || s.size() > 63) return false;
  if (s.front() == '-' || s.back() == '-') return false;
  for (char c : s) {
    if (std::isalnum(static_cast<unsigned char>(c)) == 0 && c != '-') {
      return false;
    }
  }
  return true;
}

auto IsDhcpHostname(const std::string& s) -> bool {
  if (s.empty() || s.size() > 63) return false;
  if (std::isalnum(static_cast<unsigned char>(s.front())) == 0) {
    return false;
  }
  for (char c : s) {
    if (std::isalnum(static_cast<unsigned char>(c)) == 0 && c != '-' &&
        c != '_') {
      return false;
    }
  }
  return true;
}

auto IsDomainName(const std::string& s) -> bool {
  if (s.empty() || s.size() > 253) return false;
  std::size_t pos = 0;
  while (true) {
    auto dot = s.find('.', pos);
    if (!IsHostLabel(s.substr(pos, dot == std::string::npos
                                       ? std::string::npos
                                       : dot - pos))) {
      return false;
    }
    if (dot == std::string::npos) return true;
    pos = dot + 1;
  }
}

auto IsDhcpOptionValue(const std::string& s) -> bool {
  if (s.empty()) return false;
  for (unsigned char c : s) {
    if (c < 0x20 || c >= 0x7f || c == '"' || c == '\\' || c == '#') {
      return false;
    }
  }
  return true;
}

auto IsMacAddress(const std::string& s) -> bool {
  auto parts = Split(s, ':');
  if (parts.size() != 6) return false;
  for (const auto& p : parts) {
    if (p.size() != 2) return false;
    for (char c : p) {
      if (!std::isxdigit(static_cast<unsigned char>(c))) {
        return false;
      }
    }
  }
  return true;
}

auto NormalizeMac(const std::string& s) -> std::string {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(static_cast<char>(
        std::tolower(static_cast<unsigned char>(c))));
  }
  return out;
}

auto Prefix6::NetworkString() const -> std::string {
  std::array<std::uint8_t, 16> net = addr;
  for (int i = 0; i < 16; ++i) {
    int lo = i * 8;
    if (bits >= lo + 8) continue;
    if (bits <= lo) {
      net[i] = 0;
    } else {
      net[i] = static_cast<std::uint8_t>(
          net[i] & (0xFF << (8 - (bits - lo))));
    }
  }
  std::array<char, INET6_ADDRSTRLEN> buf{};
  if (::inet_ntop(AF_INET6, net.data(), buf.data(), buf.size()) ==
      nullptr) {
    return "";
  }
  return std::string(buf.data());
}

auto ParseCidr6(const std::string& s) -> std::optional<Prefix6> {
  auto slash = s.find('/');
  // A bare address is refused: this prefix is advertised to clients,
  // and a length nobody wrote down is a length somebody guesses at.
  if (slash == std::string::npos) return std::nullopt;
  auto bits = ParseDecimal(s.substr(slash + 1), 128);
  if (!bits) return std::nullopt;
  auto host = s.substr(0, slash);
  // inet_pton is strict about v6 and has none of inet_aton's octal
  // and short-form surprises, so it is safe to lean on here.
  Prefix6 p;
  if (::inet_pton(AF_INET6, host.c_str(), p.addr.data()) != 1) {
    return std::nullopt;
  }
  p.bits = static_cast<int>(*bits);
  return p;
}

}  // namespace f::sysconfig
