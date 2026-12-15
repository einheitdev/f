/// @file zone_holding.cc
/// @brief Which zone of the system configuration an address lives in.

#include "adapters/fw/zone_holding.h"

#include <format>
#include <set>

#include "f/sysconfig/net.h"

namespace einheit::adapters::fw {

namespace sc = ::f::sysconfig;

auto ZoneHolding(const sc::SystemConfig& cfg, const std::string& address)
    -> std::expected<std::string, std::string> {
  const auto want = sc::ParseIpv4(address);
  if (!want) {
    return std::unexpected(
        std::format("'{}' is not an IPv4 address", address));
  }
  std::set<std::string> hits;
  for (const auto& i : cfg.interfaces) {
    if (i.mode != sc::AddressMode::kStatic) continue;
    if (i.zone.empty()) continue;
    const auto p = sc::ParseCidr4(i.address);
    if (p && p->Contains(*want)) hits.insert(i.zone);
  }
  if (hits.size() == 1) return *hits.begin();
  if (hits.empty()) {
    return std::unexpected(std::format(
        "{} is not in the subnet of any zone this box has an "
        "address on: a redirect needs to know which zone to emit "
        "the frame into",
        address));
  }
  std::string list;
  for (const auto& z : hits) {
    if (!list.empty()) list += ", ";
    list += z;
  }
  return std::unexpected(std::format(
      "{} falls in more than one zone ({})", address, list));
}

auto BoxAddressIn(const sc::SystemConfig& cfg, const std::string& zone)
    -> std::expected<std::string, std::string> {
  std::set<std::string> found;
  for (const auto& i : cfg.interfaces) {
    if (i.zone != zone || i.mode != sc::AddressMode::kStatic) continue;
    if (!sc::ParseCidr4(i.address)) continue;
    found.insert(i.address.substr(0, i.address.find('/')));
  }
  if (found.size() == 1) return *found.begin();
  if (found.empty()) {
    return std::unexpected(std::format(
        "this box has no static IPv4 address in zone {}", zone));
  }
  std::string list;
  for (const auto& a : found) list += (list.empty() ? "" : ", ") + a;
  return std::unexpected(std::format(
      "this box has more than one IPv4 address in zone {} ({})", zone,
      list));
}

auto HairpinAddresses(const sc::SystemConfig& cfg, const std::string& zone,
                      const std::string& inside,
                      const std::string& public_address)
    -> std::expected<std::pair<std::string, std::string>, std::string> {
  auto source = BoxAddressIn(cfg, inside);
  if (!source) {
    return std::unexpected(source.error() +
                           ": a hairpin gives the server the box's address "
                           "there as the source");
  }
  if (!public_address.empty()) {
    if (!sc::ParseIpv4(public_address)) {
      return std::unexpected(std::format(
          "'{}' is not an IPv4 address: a hairpin is reached by the "
          "forward's public IPv4 address",
          public_address));
    }
    return std::pair{public_address, *source};
  }
  auto pub = BoxAddressIn(cfg, zone);
  if (!pub) {
    return std::unexpected(pub.error() +
                           ": name the address the forward is reached by");
  }
  return std::pair{*pub, *source};
}

}  // namespace einheit::adapters::fw
