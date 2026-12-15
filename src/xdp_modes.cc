/// @file xdp_modes.cc
/// @brief Which zone ports must run generic XDP (f/xdp_modes.h).

#include "f/xdp_modes.h"

#include <linux/netdev.h>

#include <format>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/l7_abi.h"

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

namespace {

// Why `target` takes no frame from native XDP; `made_generic` when this
// plan made it generic.
auto TargetCause(const XdpPortCaps& target, bool made_generic)
    -> XdpTargetCause {
  if (made_generic) return XdpTargetCause::kMadeGeneric;
  if (!target.native) return XdpTargetCause::kNoNativeXdp;
  if (!target.runs_native) {
    return XdpTargetCause::kNoXmitWithoutNativeProgram;
  }
  return XdpTargetCause::kNoNdoXmit;
}

auto PortName(const std::string& ifname, int ifindex,
              const std::string& driver) -> std::string {
  std::string n =
      ifname.empty() ? std::format("ifindex {}", ifindex) : ifname;
  return driver.empty() ? n : std::format("{} ({})", n, driver);
}

}  // namespace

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
            why.cause = TargetCause(cit == caps.end() ? XdpPortCaps{}
                                                      : cit->second,
                                    out.contains(target));
            out.emplace(port, why);
            changed = true;
          }
        }
      }
    }
  }
  return out;
}

auto XdpAttachOrder(const std::vector<XdpZoneEdges>& zones)
    -> std::vector<std::string> {
  std::map<std::string, std::vector<std::string>> dests;
  for (const auto& z : zones) {
    auto& d = dests[z.zone];
    d.insert(d.end(), z.redirects_to.begin(), z.redirects_to.end());
  }
  std::vector<std::string> order;
  // 0 unseen, 1 on the walk's path (a cycle), 2 placed.
  std::map<std::string, int> state;
  // Depth first, each zone placed after its destinations. The depth is
  // the number of zones at most, a handful.
  auto place = [&](auto&& self, const std::string& zone) -> void {
    if (state[zone] != 0) return;
    state[zone] = 1;
    for (const auto& d : dests[zone]) {
      if (dests.contains(d)) self(self, d);
    }
    state[zone] = 2;
    order.push_back(zone);
  };
  for (const auto& z : zones) place(place, z.zone);
  return order;
}

auto XdpPortsToPromote(const std::set<int>& planned,
                       const std::map<int, XdpGenericReason>& generic,
                       const std::map<int, XdpPortCaps>& caps)
    -> std::vector<int> {
  std::vector<int> out;
  for (int idx : planned) {
    auto it = caps.find(idx);
    if (it == caps.end() || generic.contains(idx)) continue;
    if (it->second.native && !it->second.runs_native) out.push_back(idx);
  }
  return out;
}

auto DescribeGenericReason(const XdpPortCaps& port,
                           const XdpGenericReason& why) -> std::string {
  const std::string target =
      PortName(why.target_ifname, why.target_ifindex, why.target_driver);
  std::string cause;
  switch (why.cause) {
    case XdpTargetCause::kNoNativeXdp:
      cause = std::format("{} has no native XDP, and with it no "
                          "ndo_xdp_xmit to take frames redirected from "
                          "native XDP",
                          target);
      break;
    case XdpTargetCause::kNoNdoXmit:
      cause = std::format("{} runs native XDP, but its driver has no "
                          "ndo_xdp_xmit to take frames redirected from "
                          "native XDP",
                          target);
      break;
    case XdpTargetCause::kNoXmitWithoutNativeProgram:
      cause = std::format("{} offers no ndo_xdp_xmit while no native XDP "
                          "program runs on it (its driver sets one up "
                          "only for such a program), and it runs none: a "
                          "port goes native only once every port it "
                          "redirects to takes frames from native XDP, so "
                          "two such ports redirecting into each other "
                          "both stay generic",
                          target);
      break;
    case XdpTargetCause::kMadeGeneric:
      cause = std::format("{} runs generic XDP itself, and a frame "
                          "redirected from native XDP is not taken there",
                          target);
      break;
  }
  return std::format(
      "{} in zone '{}' runs generic XDP: it redirects to zone '{}', and "
      "{}. In native mode every frame forwarded that way would be "
      "dropped; generic is slower and delivers them",
      PortName(port.ifname, port.ifindex, port.driver), why.zone,
      why.dest_zone, cause);
}

auto DescribeNoNativeXdp(const XdpPortCaps& port, bool refused)
    -> std::string {
  return std::format(
      "{} {}: it runs generic XDP, which is slower and delivers every "
      "redirect",
      PortName(port.ifname, port.ifindex, port.driver),
      refused ? "refused a native XDP attach" : "has no native XDP");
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

auto InjectPorts(const std::vector<XdpPortReport>& ports)
    -> std::map<uint32_t, uint8_t> {
  std::map<uint32_t, uint8_t> out;
  for (const auto& p : ports) {
    if (p.ifindex > 0) {
      out[static_cast<uint32_t>(p.ifindex)] =
          p.generic ? l7::kInjectGeneric : l7::kInjectNative;
    }
  }
  return out;
}

}  // namespace f
