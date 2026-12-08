/// @file interfaces_view.cc
/// @brief Kernel, system configuration and policy as one row per
/// port. See interfaces_view.h.

#include "adapters/fw/interfaces_view.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <set>
#include <sstream>

#include "f/sysconfig/model.h"
#include "f/sysconfig/parse.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace fs = std::filesystem;
namespace sc = ::f::sysconfig;

auto FirstLine(const fs::path& p) -> std::string {
  std::ifstream f(p);
  std::string line;
  if (f) std::getline(f, line);
  return line;
}

auto ToInt(const std::string& s, int fallback = 0) -> int {
  if (s.empty()) return fallback;
  char* end = nullptr;
  const long v = std::strtol(s.c_str(), &end, 0);
  return end == s.c_str() ? fallback : static_cast<int>(v);
}

// eth2 before eth10: digits compare as numbers.
auto NaturalLess(const std::string& a, const std::string& b) -> bool {
  size_t i = 0, j = 0;
  while (i < a.size() && j < b.size()) {
    const bool da = std::isdigit(static_cast<unsigned char>(a[i])) != 0;
    const bool db = std::isdigit(static_cast<unsigned char>(b[j])) != 0;
    if (da && db) {
      size_t ie = i, je = j;
      while (ie < a.size() &&
             std::isdigit(static_cast<unsigned char>(a[ie])) != 0) {
        ++ie;
      }
      while (je < b.size() &&
             std::isdigit(static_cast<unsigned char>(b[je])) != 0) {
        ++je;
      }
      auto na = a.substr(i, ie - i), nb = b.substr(j, je - j);
      na.erase(0, std::min(na.find_first_not_of('0'), na.size() - 1));
      nb.erase(0, std::min(nb.find_first_not_of('0'), nb.size() - 1));
      if (na.size() != nb.size()) return na.size() < nb.size();
      if (na != nb) return na < nb;
      i = ie;
      j = je;
      continue;
    }
    if (a[i] != b[j]) return a[i] < b[j];
    ++i;
    ++j;
  }
  return a.size() - i < b.size() - j;
}

// The bytes of an address and its family, or family 0.
struct Addr {
  int family = 0;
  unsigned char raw[16] = {};
};

auto ParseAddr(const std::string& text) -> Addr {
  Addr a;
  if (::inet_pton(AF_INET, text.c_str(), a.raw) == 1) {
    a.family = AF_INET;
  } else if (::inet_pton(AF_INET6, text.c_str(), a.raw) == 1) {
    a.family = AF_INET6;
  }
  return a;
}

// True when `ip` is inside `cidr` ("10.0.0.1/24").
auto Inside(const Addr& ip, const std::string& cidr) -> bool {
  const auto slash = cidr.find('/');
  const auto net = ParseAddr(cidr.substr(0, slash));
  if (net.family == 0 || net.family != ip.family) return false;
  const int width = net.family == AF_INET ? 32 : 128;
  const int len = slash == std::string::npos
                      ? width
                      : std::clamp(ToInt(cidr.substr(slash + 1), width), 0,
                                   width);
  for (int bit = 0; bit < len; ++bit) {
    const unsigned char mask = 0x80 >> (bit % 8);
    if ((ip.raw[bit / 8] & mask) != (net.raw[bit / 8] & mask)) return false;
  }
  return true;
}

auto IsLoopback(const Addr& a) -> bool {
  if (a.family == AF_INET) return a.raw[0] == 127;
  if (a.family != AF_INET6) return false;
  static const unsigned char kOne[16] = {0, 0, 0, 0, 0, 0, 0, 0,
                                         0, 0, 0, 0, 0, 0, 0, 1};
  // ::1, and 127.0.0.0/8 as an IPv4-mapped address.
  static const unsigned char kMapped[12] = {0, 0, 0, 0, 0,    0,
                                            0, 0, 0, 0, 0xff, 0xff};
  return std::memcmp(a.raw, kOne, 16) == 0 ||
         (std::memcmp(a.raw, kMapped, 12) == 0 && a.raw[12] == 127);
}

auto LinkLocal(const std::string& cidr) -> bool {
  return cidr.starts_with("fe80:") || cidr.starts_with("FE80:");
}

auto Joined(const std::vector<std::string>& v, const char* sep = ", ")
    -> std::string {
  std::string out;
  for (const auto& s : v) out += (out.empty() ? "" : sep) + s;
  return out;
}

// "eth0, eth1, eth2 +5": a list that does not grow with the box.
auto Brief(const std::vector<std::string>& v, size_t most) -> std::string {
  std::string out;
  for (size_t i = 0; i < v.size() && i < most; ++i) {
    out += (out.empty() ? "" : ", ") + v[i];
  }
  if (v.size() > most) out += std::format(" +{}", v.size() - most);
  return out;
}

}  // namespace

auto ReadKernelInterfaces(const std::string& sysfs_net,
                          const std::string& proc_net)
    -> std::vector<KernelIface> {
  std::vector<KernelIface> out;
  std::error_code ec;
  for (const auto& entry : fs::directory_iterator(sysfs_net, ec)) {
    const auto dir = entry.path();
    KernelIface k;
    k.name = dir.filename().string();
    // 772 is ARPHRD_LOOPBACK.
    if (k.name == "lo" || FirstLine(dir / "type") == "772") continue;
    if (!fs::exists(dir / "ifindex", ec)) continue;
    k.mac = FirstLine(dir / "address");
    k.operstate = FirstLine(dir / "operstate");
    k.speed_mbps = std::max(0, ToInt(FirstLine(dir / "speed")));
    k.mtu = ToInt(FirstLine(dir / "mtu"));
    k.admin_up = (ToInt(FirstLine(dir / "flags")) & IFF_UP) != 0;
    std::ifstream uevent(dir / "uevent");
    for (std::string line; std::getline(uevent, line);) {
      if (line.starts_with("DEVTYPE=")) k.kind = line.substr(8);
    }
    if (k.kind.empty()) {
      k.kind = fs::exists(dir / "device", ec) ? "port" : "virtual";
    }
    if (k.kind == "vlan") {
      std::error_code lower_ec;
      for (const auto& l : fs::directory_iterator(dir, lower_ec)) {
        const auto n = l.path().filename().string();
        if (n.starts_with("lower_")) k.parent = n.substr(6);
      }
      // "eth1.100  VID: 100  REORDER_HDR: 1 ..."
      std::ifstream vlan(fs::path(proc_net) / "vlan" / k.name);
      for (std::string line; std::getline(vlan, line);) {
        const auto at = line.find("VID:");
        if (at != std::string::npos) {
          k.vlan = ToInt(line.substr(at + 4));
          break;
        }
      }
      // Without the proc file, the name says it where it is the
      // kernel's own `<parent>.<id>`.
      if (k.vlan == 0 && !k.parent.empty() &&
          k.name.starts_with(k.parent + ".")) {
        k.vlan = ToInt(k.name.substr(k.parent.size() + 1));
      }
    }
    out.push_back(std::move(k));
  }
  std::sort(out.begin(), out.end(),
            [](const KernelIface& a, const KernelIface& b) {
              return NaturalLess(a.name, b.name);
            });
  return out;
}

auto AddAddresses(std::vector<KernelIface>* ifaces) -> void {
  struct ifaddrs* list = nullptr;
  if (::getifaddrs(&list) != 0) return;
  std::map<std::string, KernelIface*> by_name;
  for (auto& k : *ifaces) by_name[k.name] = &k;
  auto prefix_of = [](const struct sockaddr* mask, int bytes) {
    if (mask == nullptr) return bytes * 8;
    const auto* raw =
        mask->sa_family == AF_INET
            ? reinterpret_cast<const unsigned char*>(
                  &reinterpret_cast<const struct sockaddr_in*>(mask)
                       ->sin_addr)
            : reinterpret_cast<const unsigned char*>(
                  &reinterpret_cast<const struct sockaddr_in6*>(mask)
                       ->sin6_addr);
    int n = 0;
    for (int i = 0; i < bytes; ++i) {
      for (int bit = 7; bit >= 0; --bit) {
        if ((raw[i] >> bit) & 1) ++n;
      }
    }
    return n;
  };
  for (auto* ifa = list; ifa != nullptr; ifa = ifa->ifa_next) {
    if (ifa->ifa_name == nullptr || ifa->ifa_addr == nullptr) continue;
    const auto it = by_name.find(ifa->ifa_name);
    if (it == by_name.end()) continue;
    char buf[INET6_ADDRSTRLEN] = {};
    if (ifa->ifa_addr->sa_family == AF_INET) {
      ::inet_ntop(AF_INET,
                  &reinterpret_cast<struct sockaddr_in*>(ifa->ifa_addr)
                       ->sin_addr,
                  buf, sizeof(buf));
      it->second->addresses.push_back(
          std::format("{}/{}", buf, prefix_of(ifa->ifa_netmask, 4)));
    } else if (ifa->ifa_addr->sa_family == AF_INET6) {
      ::inet_ntop(AF_INET6,
                  &reinterpret_cast<struct sockaddr_in6*>(ifa->ifa_addr)
                       ->sin6_addr,
                  buf, sizeof(buf));
      it->second->addresses.push_back(
          std::format("{}/{}", buf, prefix_of(ifa->ifa_netmask, 16)));
    }
  }
  ::freeifaddrs(list);
}

auto DefaultRouteInterfaces(std::string_view proc_net_route)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  std::istringstream in{std::string(proc_net_route)};
  std::string line;
  std::getline(in, line);
  while (std::getline(in, line)) {
    std::istringstream cols(line);
    std::string iface, dest, gw, flags, refcnt, use, metric, mask;
    cols >> iface >> dest >> gw >> flags >> refcnt >> use >> metric >> mask;
    if (iface.empty() || dest != "00000000" || mask != "00000000") continue;
    if (std::find(out.begin(), out.end(), iface) == out.end()) {
      out.push_back(iface);
    }
  }
  return out;
}

auto SessionInterface(const std::string& remote_ip,
                      const std::vector<KernelIface>& ifaces)
    -> SessionPath {
  SessionPath out;
  out.remote = remote_ip;
  const auto ip = ParseAddr(remote_ip);
  if (ip.family == 0) {
    out.words = "The dashboard cannot tell where your browser's session "
                "comes from, so it cannot tell which port carries it. "
                "Treat every address and zone change as one that could "
                "cut you off: the confirm window is what brings you back.";
    return out;
  }
  if (IsLoopback(ip)) {
    out.words = std::format(
        "Your browser reaches the dashboard from the box itself ({}): "
        "through an SSH tunnel or a proxy on it. The dashboard cannot "
        "see which port that tunnel arrives on. Treat every address and "
        "zone change as one that could cut you off: the confirm window "
        "is what brings you back.",
        remote_ip);
    return out;
  }
  // The longest prefix that holds the browser's address.
  int best = -1;
  for (const auto& k : ifaces) {
    for (const auto& a : k.addresses) {
      if (!Inside(ip, a)) continue;
      const auto slash = a.find('/');
      const int len = slash == std::string::npos
                          ? 0 : ToInt(a.substr(slash + 1));
      if (len > best) {
        best = len;
        out.iface = k.name;
      }
    }
  }
  if (best >= 0) {
    out.known = true;
    out.words = std::format(
        "Your session ({}) arrives on {}. A change to its address, its "
        "zone or the rules of its zone can cut you off; if it does, do "
        "nothing: the change reverts by itself when the confirm window "
        "ends.",
        remote_ip, out.iface);
    return out;
  }
  out.words = std::format(
      "Your session comes from {}, which is on none of this box's own "
      "networks: it is routed here, most likely through the uplink. "
      "Treat a change to the uplink or to a route as one that could cut "
      "you off: the confirm window is what brings you back.",
      remote_ip);
  return out;
}

auto InterfacesView(const InterfacesInput& in) -> json {
  const auto parsed = sc::ParseSystemConfigString(in.system_text);
  const auto live = sc::ParseSystemConfigString(in.system_live);
  const sc::SystemConfig* cfg = parsed ? &*parsed : nullptr;
  const sc::SystemConfig* cfg_live = live ? &*live : nullptr;

  auto zone_in = [](const std::vector<PolicyZone>& zones,
                    const std::string& iface) -> std::string {
    for (const auto& z : zones) {
      if (std::find(z.interfaces.begin(), z.interfaces.end(), iface) !=
          z.interfaces.end()) {
        return z.name;
      }
    }
    return {};
  };
  // What fd has attached, by interface.
  std::map<std::string, std::string> attach;
  if (in.fd_zones.is_array()) {
    for (const auto& z : in.fd_zones) {
      std::set<std::string> on;
      for (const auto& a : z.value("attached", json::array())) {
        if (a.is_string()) on.insert(a.get<std::string>());
      }
      for (const auto& i : z.value("interfaces", json::array())) {
        if (!i.is_string()) continue;
        const auto name = i.get<std::string>();
        attach[name] = on.count(name) > 0 ? z.value("xdp_mode", "attached")
                                          : std::string("not attached");
      }
    }
  }

  // Every name there is: the kernel's and the configuration's.
  std::map<std::string, const KernelIface*> kernel;
  for (const auto& k : in.kernel) kernel[k.name] = &k;
  std::vector<std::string> names;
  for (const auto& k : in.kernel) names.push_back(k.name);
  if (cfg != nullptr) {
    for (const auto& i : cfg->interfaces) {
      if (kernel.count(i.name) == 0) names.push_back(i.name);
    }
  }
  std::sort(names.begin(), names.end(), NaturalLess);
  auto parent_of = [&](const std::string& name) -> std::string {
    const auto k = kernel.find(name);
    if (k != kernel.end() && !k->second->parent.empty()) {
      return k->second->parent;
    }
    if (cfg != nullptr) {
      if (const auto* i = cfg->FindInterface(name);
          i != nullptr && i->vlan != 0) {
        return i->parent;
      }
    }
    return {};
  };
  std::map<std::string, std::vector<std::string>> children;
  std::vector<std::string> tops;
  for (const auto& n : names) {
    const auto p = parent_of(n);
    if (!p.empty() &&
        std::find(names.begin(), names.end(), p) != names.end()) {
      children[p].push_back(n);
    } else {
      tops.push_back(n);
    }
  }

  json rows = json::array();
  int up = 0, down = 0, vlans = 0, unfiltered = 0, changed_n = 0;
  auto row_of = [&](const std::string& name, const std::string& parent) {
    const auto kit = kernel.find(name);
    const KernelIface* k = kit != kernel.end() ? kit->second : nullptr;
    const sc::Interface* c = cfg != nullptr ? cfg->FindInterface(name)
                                            : nullptr;
    const sc::Interface* l =
        cfg_live != nullptr ? cfg_live->FindInterface(name) : nullptr;
    const int vlan = k != nullptr && k->vlan != 0 ? k->vlan
                     : (c != nullptr ? c->vlan : 0);
    std::string link = "absent", link_state = "bad", speed;
    if (k != nullptr) {
      const bool carrier = k->operstate == "up" || k->operstate == "unknown";
      if (!k->admin_up) {
        link = "off";
        link_state = "warn";
        ++down;
      } else if (carrier) {
        link = "up";
        link_state = "good";
        ++up;
      } else {
        link = "down";
        link_state = "bad";
        ++down;
      }
      if (k->speed_mbps >= 1000) {
        speed = k->speed_mbps % 1000 == 0
                    ? std::format("{}G", k->speed_mbps / 1000)
                    : std::format("{:.1f}G", k->speed_mbps / 1000.0);
      } else if (k->speed_mbps > 0) {
        speed = std::format("{}M", k->speed_mbps);
      }
    }
    if (vlan != 0) ++vlans;
    std::vector<std::string> shown, all;
    if (k != nullptr) {
      for (const auto& a : k->addresses) {
        all.push_back(a);
        if (!LinkLocal(a)) shown.push_back(a);
      }
    }
    const bool external =
        c != nullptr ? c->addressing == sc::Addressing::kExternal
                     : (cfg != nullptr &&
                        cfg->addressing == sc::Addressing::kExternal);
    std::string mode, cfg_text, drift;
    if (c == nullptr) {
      cfg_text = "not declared";
    } else if (external) {
      cfg_text = "the host's";
    } else if (c->mode == sc::AddressMode::kDhcpClient) {
      mode = "dhcp";
      cfg_text = "dhcp";
    } else if (c->mode == sc::AddressMode::kStatic) {
      mode = "static";
      cfg_text = c->address;
      if (k != nullptr && !c->address.empty() &&
          std::find(all.begin(), all.end(), c->address) == all.end()) {
        drift = std::format("{} is configured and not on the link",
                            c->address);
      }
    } else {
      mode = "none";
      cfg_text = "no address";
    }
    if (c != nullptr && !c->address6.empty()) {
      cfg_text += (cfg_text.empty() ? "" : ", ") + c->address6;
    }
    // A static port's default gateway is said with its address: it is
    // the same line of the configuration to whoever reads the list.
    const std::string gateway =
        c != nullptr && !external && mode == "static" ? c->gateway
                                                      : std::string();
    if (!gateway.empty()) cfg_text += ", gateway " + gateway;
    const auto pz = zone_in(in.policy_zones, name);
    const auto pz_live = zone_in(in.policy_live, name);
    const bool sys_changed =
        (c == nullptr) != (l == nullptr) ||
        (c != nullptr && l != nullptr &&
         (c->address != l->address || c->address6 != l->address6 ||
          c->gateway != l->gateway || c->mode != l->mode ||
          c->zone != l->zone || c->vlan != l->vlan ||
          c->parent != l->parent));
    const bool changed = sys_changed || pz != pz_live;
    if (changed) ++changed_n;
    const bool can_policy = vlan == 0 && IsInterfaceName(name);
    std::string policy_why;
    if (vlan != 0) {
      policy_why = std::format(
          "The firewall does not filter on a VLAN sub-interface: native "
          "XDP runs on {} before the kernel strips the tag. Put {} in "
          "the zone and match pkt.vlan_id == {} in its rules.",
          parent.empty() ? std::string("the parent port") : parent,
          parent.empty() ? std::string("the parent port") : parent, vlan);
    } else if (!can_policy) {
      policy_why = "The policy cannot name this interface: FWL takes "
                   "lowercase letters, digits and _.";
    }
    if (pz.empty() && can_policy && k != nullptr) ++unfiltered;
    const auto kids = children.find(name);
    const size_t n_kids = kids != children.end() ? kids->second.size() : 0;
    std::string role;
    if (std::find(in.default_route.begin(), in.default_route.end(), name) !=
        in.default_route.end()) {
      role = "uplink";
    }
    if (n_kids > 0) {
      role += (role.empty() ? "" : ", ") +
              std::format("trunk ({} VLAN{})", n_kids, n_kids == 1 ? "" : "s");
    }
    if (vlan != 0) role = std::format("VLAN {}", vlan);
    const bool session = in.session.known && in.session.iface == name;
    const auto at = attach.find(name);
    const std::string kind =
        vlan != 0 ? std::format("VLAN {}", vlan)
                  : (k != nullptr ? k->kind : std::string("declared"));
    rows.push_back({
        {"name", name},
        {"parent", parent},
        {"children", n_kids},
        {"kind", kind},
        {"vlan", vlan},
        {"present", k != nullptr},
        {"link", link},
        {"link_state", link_state},
        {"speed", speed},
        {"mtu", k != nullptr ? std::to_string(k->mtu) : std::string()},
        {"mac", k != nullptr ? k->mac : std::string()},
        {"admin", k == nullptr ? "" : (k->admin_up ? "up" : "down")},
        {"addrs", Brief(shown, 2)},
        {"addrs_all", Joined(all)},
        {"declared", c != nullptr},
        {"external", external},
        {"mode", mode},
        {"address", c != nullptr ? c->address : std::string()},
        {"address6", c != nullptr ? c->address6 : std::string()},
        {"gateway", gateway},
        {"cfg_text", cfg_text},
        {"drift", drift},
        {"sys_zone", c != nullptr ? c->zone : std::string()},
        {"policy_zone", pz},
        {"policy_zone_live", pz_live},
        {"attach", at != attach.end() ? at->second : std::string()},
        // Why there is no attach word, when it is that fd was silent.
        {"attach_unknown", in.fd_why},
        {"can_policy", can_policy},
        {"policy_why", policy_why},
        {"role", role},
        {"session", session},
        {"changed", changed},
        {"keys", std::format("{} {} {} {}",
                             vlan != 0 ? std::format("vlan {} vid {}", vlan,
                                                     vlan)
                                       : std::string(),
                             k != nullptr ? k->mac : std::string(),
                             Joined(all, " "), session ? "session" : "")},
    });
  };
  for (const auto& top : tops) {
    row_of(top, "");
    const auto kids = children.find(top);
    if (kids == children.end()) continue;
    for (const auto& kid : kids->second) row_of(kid, top);
  }

  // The zones a port can be put in, for the pickers.
  json zones = json::array();
  for (const auto& z : in.policy_zones) {
    if (z.endpoints) continue;
    const auto n = in.rule_counts.is_object()
                       ? in.rule_counts.value(z.name, 0) : 0;
    zones.push_back(
        {{"value", z.name},
         {"label", z.name},
         {"sub", z.interfaces.empty() ? std::string("no port")
                                      : Brief(z.interfaces, 3)},
         {"keys", Joined(z.interfaces, " ")},
         {"count", std::format("{} port{} · {} rule{}",
                               z.interfaces.size(),
                               z.interfaces.size() == 1 ? "" : "s", n,
                               n == 1 ? "" : "s")},
         {"editable", z.editable}});
  }
  json sys_zones = json::array();
  if (cfg != nullptr) {
    for (const auto& z : cfg->zones) {
      const auto members = cfg->InterfaceNamesInZone(z.name);
      std::string serves;
      if (cfg->ZoneServesDhcp(z.name)) serves = "DHCP";
      if (cfg->ZoneServesDns(z.name)) {
        serves += (serves.empty() ? "" : ", ") + std::string("DNS");
      }
      sys_zones.push_back(
          {{"value", z.name},
           {"label", z.name},
           {"sub", (members.empty() ? std::string("no port")
                                    : Brief(members, 3)) +
                       (serves.empty() ? "" : " · serves " + serves)},
           {"keys", Joined(members, " ")},
           {"count", std::format("{} port{}", members.size(),
                                 members.size() == 1 ? "" : "s")}});
    }
  }
  const bool external =
      cfg != nullptr && cfg->addressing == sc::Addressing::kExternal;
  return {
      {"rows", std::move(rows)},
      {"zones", std::move(zones)},
      {"sys_zones", std::move(sys_zones)},
      {"counts",
       {{"total", names.size()},
        {"up", up},
        {"down", down},
        {"vlans", vlans},
        {"unfiltered", unfiltered},
        {"changed", changed_n}}},
      {"system",
       {{"parses", cfg != nullptr},
        {"external", external},
        {"addressing", external ? "external" : "f"}}},
  };
}

}  // namespace einheit::adapters::fw
