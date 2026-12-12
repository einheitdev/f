/// @file xdp_modes.cc
/// @brief Which zone ports must run generic XDP (f/xdp_modes.h).

#include "f/xdp_modes.h"

#include <linux/netdev.h>

#include <format>
#include <map>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace f {

static_assert(kXdpActBasic == NETDEV_XDP_ACT_BASIC);
static_assert(kXdpActNdoXmit == NETDEV_XDP_ACT_NDO_XMIT);

auto AcceptsNativeRedirect(const XdpPortCaps& port) -> bool {
  // A target running generic XDP is refused by the drivers that
  // allocate their XDP transmit rings only for a native program, and
  // a driver without native XDP has no `ndo_xdp_xmit` at all.
  if (!port.native) return false;
  // Before 6.3 nothing more can be asked (f/xdp_modes.h).
  if (!port.features_known) return true;
  return (port.features & kXdpActNdoXmit) != 0;
}

auto PlanGenericPorts(const std::vector<XdpZoneEdges>& zones,
                      const std::map<int, XdpPortCaps>& caps)
    -> std::map<int, XdpGenericReason> {
  std::map<std::string, std::vector<int>> zone_ports;
  for (const auto& z : zones) {
    auto& ports = zone_ports[z.zone];
    ports.insert(ports.end(), z.ifindexes.begin(), z.ifindexes.end());
  }
  auto native = [&](int ifindex) {
    auto it = caps.find(ifindex);
    return it == caps.end() || it->second.native;
  };
  std::map<int, XdpGenericReason> out;
  // Whether `ifindex` can take a frame from native XDP now, counting
  // the ports this plan has already made generic.
  auto accepts = [&](int ifindex) {
    if (out.contains(ifindex)) return false;
    auto it = caps.find(ifindex);
    return it == caps.end() || AcceptsNativeRedirect(it->second);
  };
  // Each pass makes at least one more port generic or ends, so this
  // ends after at most one pass per port.
  for (bool changed = true; changed;) {
    changed = false;
    for (const auto& z : zones) {
      for (const auto& dest : z.redirects_to) {
        auto dit = zone_ports.find(dest);
        if (dit == zone_ports.end()) continue;
        for (int target : dit->second) {
          if (accepts(target)) continue;
          for (int port : z.ifindexes) {
            if (!native(port) || out.contains(port)) continue;
            XdpGenericReason why;
            why.zone = z.zone;
            why.dest_zone = dest;
            why.target_ifindex = target;
            auto cit = caps.find(target);
            if (cit != caps.end()) {
              why.target_ifname = cit->second.ifname;
              why.target_driver = cit->second.driver;
            }
            why.target_lacks_xmit = !out.contains(target);
            out.emplace(port, why);
            changed = true;
          }
        }
      }
    }
  }
  return out;
}

auto DescribeGenericReason(const XdpPortCaps& port,
                           const XdpGenericReason& why) -> std::string {
  auto name = [](const std::string& ifname, int ifindex,
                 const std::string& driver) {
    std::string n = ifname.empty() ? std::format("ifindex {}", ifindex)
                                   : ifname;
    return driver.empty() ? n : std::format("{} ({})", n, driver);
  };
  const std::string target =
      name(why.target_ifname, why.target_ifindex, why.target_driver);
  const std::string cause =
      why.target_lacks_xmit
          ? std::format("{} cannot take frames redirected from native "
                        "XDP (its driver has no ndo_xdp_xmit, or no "
                        "native XDP)",
                        target)
          : std::format("{} runs generic XDP itself, and a frame "
                        "redirected from native XDP is not taken there",
                        target);
  return std::format(
      "{} in zone '{}' runs generic XDP: it redirects to zone '{}', and "
      "{}. In native mode every frame forwarded that way would be "
      "dropped; generic is slower and delivers them",
      name(port.ifname, port.ifindex, port.driver), why.zone,
      why.dest_zone, cause);
}

auto XdpPortsJson(const std::vector<XdpPortReport>& ports,
                  bool features_known) -> nlohmann::json {
  nlohmann::json arr = nlohmann::json::array();
  for (const auto& p : ports) {
    arr.push_back({
        {"interface", p.ifname},
        {"zone", p.zone},
        {"driver", p.driver},
        {"mode", p.generic ? "generic" : "native"},
        {"reason", p.reason},
    });
  }
  return {{"features_known", features_known}, {"ports", arr}};
}

auto XdpGenericReasons(const std::vector<XdpPortReport>& ports,
                       const std::string& zone) -> nlohmann::json {
  nlohmann::json arr = nlohmann::json::array();
  for (const auto& p : ports) {
    if (p.zone == zone && p.generic && !p.reason.empty()) {
      arr.push_back(p.reason);
    }
  }
  return arr;
}

}  // namespace f
