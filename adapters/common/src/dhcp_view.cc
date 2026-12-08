/// @file dhcp_view.cc
/// @brief The DHCP servers of a system configuration, as JSON.

#include "adapters/fw/dhcp_view.h"

#include <format>
#include <map>
#include <string>

namespace einheit::adapters::fw {
namespace {

using nlohmann::json;
namespace sc = ::f::sysconfig;

}  // namespace

auto FormatLeaseTime(std::uint32_t seconds) -> std::string {
  if (seconds != 0 && seconds % 86400 == 0) {
    return std::format("{}d", seconds / 86400);
  }
  if (seconds != 0 && seconds % 3600 == 0) {
    return std::format("{}h", seconds / 3600);
  }
  if (seconds != 0 && seconds % 60 == 0) {
    return std::format("{}m", seconds / 60);
  }
  return std::format("{}s", seconds);
}

auto DhcpOptionName(int code) -> std::string {
  static const std::map<int, const char*> kNames = {
      {2, "time offset"},
      {4, "time server"},
      {7, "log server"},
      {12, "hostname"},
      {26, "interface MTU"},
      {28, "broadcast address"},
      {33, "static routes"},
      {43, "vendor specific"},
      {44, "NetBIOS name server"},
      {46, "NetBIOS node type"},
      {60, "vendor class"},
      {66, "TFTP server name"},
      {67, "boot file name"},
      {69, "SMTP server"},
      {72, "web server"},
      {100, "POSIX timezone"},
      {101, "timezone name"},
      {114, "captive portal"},
      {120, "SIP server"},
      {121, "classless static routes"},
      {138, "CAPWAP controller"},
      {150, "TFTP server address"},
      {249, "classless static routes (Microsoft)"},
      {252, "proxy auto-config (WPAD)"},
  };
  auto it = kNames.find(code);
  return it == kNames.end() ? std::string() : it->second;
}

auto DhcpServerJson(const sc::SystemConfig& cfg, const sc::DhcpServer& d)
    -> json {
  const auto hand = cfg.Handout(d);
  // As written, and what that hands out: they differ when a pool is
  // written as a network.
  json ranges = json::array();
  for (const auto& r : d.Ranges()) ranges.push_back(r.Written());
  json pools = json::array();
  for (const auto& r : hand.pools) pools.push_back(r.start + "-" + r.end);
  json options = json::array();
  for (const auto& o : d.options) {
    options.push_back({{"code", o.code},
                       {"name", DhcpOptionName(o.code)},
                       {"value", o.value}});
  }
  json reservations = json::array();
  for (const auto& r : d.reservations) {
    reservations.push_back({{"mac", r.mac},
                            {"address", r.address},
                            {"hostname", r.hostname}});
  }
  return {
      {"zone", d.bind.zone},
      {"interfaces", cfg.InterfaceNamesInZone(d.bind.zone)},
      {"served", hand.served},
      {"address", hand.address},
      {"subnet", hand.subnet},
      {"ranges", ranges},
      {"pools", pools},
      {"lease", FormatLeaseTime(d.lease_seconds)},
      {"lease_seconds", d.lease_seconds},
      {"static_only", d.static_only},
      {"gateway", hand.gateway},
      {"gateway_is_box", hand.gateway_is_box},
      {"dns", hand.dns},
      {"dns_is_box", hand.dns_is_box},
      {"ntp", hand.ntp},
      {"ntp_is_box", hand.ntp_is_box},
      {"domain", d.domain},
      {"search", d.search},
      {"options", options},
      {"reservations", reservations},
      {"set",
       {{"gateway", d.gateway},
        {"dns", d.dns_servers},
        {"ntp", d.ntp_servers}}},
  };
}

auto DhcpServersJson(const sc::SystemConfig& cfg) -> json {
  json servers = json::array();
  for (const auto& d : cfg.dhcp) {
    servers.push_back(DhcpServerJson(cfg, d));
  }
  json free_zones = json::array();
  for (const auto& z : cfg.zones) {
    if (cfg.ZoneServesDhcp(z.name)) continue;
    bool client = false;
    for (const auto* i : cfg.InterfacesInZone(z.name)) {
      if (i->mode == sc::AddressMode::kDhcpClient) client = true;
    }
    if (!client) free_zones.push_back(z.name);
  }
  return {{"servers", servers}, {"free_zones", free_zones}};
}

}  // namespace einheit::adapters::fw
