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

}  // namespace einheit::adapters::fw
