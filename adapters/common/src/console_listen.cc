/// @file console_listen.cc
/// @brief Where `--bind management` listens. See console_listen.h.

#include "adapters/fw/console_listen.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>

#include <algorithm>
#include <cctype>
#include <format>
#include <optional>
#include <utility>

namespace einheit::adapters::fw {
namespace {

auto Trim(std::string_view s) -> std::string_view {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
    s.remove_prefix(1);
  }
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
    s.remove_suffix(1);
  }
  return s;
}

auto IsWord(unsigned char c) -> bool {
  return std::isalnum(c) != 0 || c == '_' || c == '-' || c == '.';
}

// The next word of `s` from `at`, and where it ends.
auto WordAt(std::string_view s, std::size_t at) -> std::string {
  while (at < s.size() && std::isspace(static_cast<unsigned char>(s[at]))) {
    ++at;
  }
  std::size_t end = at;
  while (end < s.size() && IsWord(static_cast<unsigned char>(s[end]))) ++end;
  return std::string(s.substr(at, end - at));
}

// Whether `line` holds `needle` as a whole word.
auto HasWord(std::string_view line, std::string_view needle) -> bool {
  std::size_t at = 0;
  while ((at = line.find(needle, at)) != std::string_view::npos) {
    const bool left = at == 0 ||
                      !IsWord(static_cast<unsigned char>(line[at - 1]));
    const auto end = at + needle.size();
    const bool right = end >= line.size() ||
                       !IsWord(static_cast<unsigned char>(line[end]));
    if (left && right) return true;
    at = end;
  }
  return false;
}

// Whether an `allow` line admits TCP to `port`: `pkt.dst_port == 443`
// or `pkt.dst_port in [22, 443]`. A range or a table is not read: a
// zone that admits the port only so is not taken for a management
// zone, which errs toward loopback.
auto AdmitsPort(std::string_view line, std::uint16_t port) -> bool {
  if (!line.starts_with("allow") || !HasWord(line, "tcp")) return false;
  const auto at = line.find("dst_port");
  if (at == std::string_view::npos) return false;
  auto rest = Trim(line.substr(at + 8));
  const auto number = std::to_string(port);
  if (rest.starts_with("==")) {
    return WordAt(rest, 2) == number;
  }
  if (rest.starts_with("in")) {
    const auto open = rest.find('[');
    const auto close = rest.find(']');
    if (open == std::string_view::npos || close == std::string_view::npos ||
        close < open) {
      return false;
    }
    return HasWord(rest.substr(open + 1, close - open - 1), number);
  }
  return false;
}

}  // namespace

auto ListenZones(std::string_view policy, std::uint16_t port)
    -> std::vector<ListenZone> {
  std::vector<ListenZone> zones;
  auto find = [&zones](const std::string& name) -> ListenZone* {
    for (auto& z : zones) {
      if (z.name == name) return &z;
    }
    return nullptr;
  };
  std::string block;
  std::vector<std::pair<std::string, std::string>> redirects;
  std::vector<std::string> admitting;
  std::size_t at = 0;
  while (at <= policy.size()) {
    auto end = policy.find('\n', at);
    if (end == std::string_view::npos) end = policy.size();
    auto line = policy.substr(at, end - at);
    at = end + 1;
    if (const auto hash = line.find('#'); hash != std::string_view::npos) {
      line = line.substr(0, hash);
    }
    line = Trim(line);
    if (line.empty()) continue;
    if (line.starts_with("zone ") || line.starts_with("zone\t")) {
      // zone lan = [lan0, lan1] { ... }
      ListenZone z;
      z.name = WordAt(line, 4);
      const auto open = line.find('[');
      const auto close = line.find(']');
      if (!z.name.empty() && open != std::string_view::npos &&
          close != std::string_view::npos && close > open) {
        auto list = line.substr(open + 1, close - open - 1);
        std::size_t i = 0;
        while (i < list.size()) {
          const auto word = WordAt(list, i);
          if (!word.empty()) z.interfaces.push_back(word);
          const auto comma = list.find(',', i);
          if (comma == std::string_view::npos) break;
          i = comma + 1;
        }
        if (find(z.name) == nullptr) zones.push_back(std::move(z));
      }
      block.clear();
      continue;
    }
    if (line.front() == '@') {
      // @xdp(lan) opens a zone's block; any other hook closes it.
      block.clear();
      if (line.starts_with("@xdp(")) {
        const auto close = line.find(')');
        if (close != std::string_view::npos) {
          block = std::string(Trim(line.substr(5, close - 5)));
        }
      }
      continue;
    }
    if (block.empty()) continue;
    if (AdmitsPort(line, port)) admitting.push_back(block);
    if (line.starts_with("redirect to ")) {
      redirects.emplace_back(block, WordAt(line, 12));
    }
  }
  for (const auto& name : admitting) {
    if (auto* z = find(name)) z->admits = true;
  }
  for (const auto& [from, to] : redirects) {
    auto* z = find(to);
    if (z != nullptr && from != to) z->uplink = true;
  }
  return zones;
}

auto ChooseListen(
    std::string_view policy, std::uint16_t port, bool lan_allowed,
    const std::function<std::vector<std::string>(const std::string&)>&
        addresses_of) -> ListenChoice {
  ListenChoice out;
  if (!lan_allowed) {
    out.why = "the console-lan feature is off on this box, so the console "
              "is on loopback only";
    return out;
  }
  const auto zones = ListenZones(policy, port);
  // A policy in which no zone leaves through another has not said
  // which side is the outside: a host firewall with every port in one
  // zone, a factory box nobody provisioned. Every one of its ports may
  // face the internet, so none is taken for a management port.
  const bool has_uplink =
      std::any_of(zones.begin(), zones.end(),
                  [](const ListenZone& z) { return z.uplink; });
  if (!has_uplink) {
    out.why = "the policy names no uplink (no zone has `redirect to` "
              "another), so this box cannot tell its inside from its "
              "outside and the console is on loopback";
    return out;
  }
  bool any = false;
  for (const auto& z : zones) {
    if (!z.admits || z.uplink) continue;
    any = true;
    for (const auto& ifname : z.interfaces) {
      const auto addresses = addresses_of ? addresses_of(ifname)
                                          : std::vector<std::string>{};
      if (addresses.empty()) continue;
      out.address = addresses.front();
      out.zone = z.name;
      out.interface = ifname;
      out.why = std::format(
          "zone {} admits TCP {} and no zone leaves through it; {} is {}'s "
          "address",
          z.name, port, out.address, ifname);
      return out;
    }
  }
  out.why = any ? std::format("a zone admits TCP {}, but none of its "
                              "interfaces has an IPv4 address yet, so the "
                              "console is on loopback",
                              port)
                : std::format("no zone of the policy admits TCP {} (the "
                              "uplink does not count), so the console is "
                              "on loopback",
                              port);
  return out;
}

auto KernelAddressesOf(const std::string& interface)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  ifaddrs* list = nullptr;
  if (::getifaddrs(&list) != 0) return out;
  for (auto* a = list; a != nullptr; a = a->ifa_next) {
    if (a->ifa_addr == nullptr || a->ifa_addr->sa_family != AF_INET ||
        interface != a->ifa_name) {
      continue;
    }
    const auto* in = reinterpret_cast<const sockaddr_in*>(a->ifa_addr);
    const auto host = ntohl(in->sin_addr.s_addr);
    // 169.254/16 is nobody's management address.
    if ((host >> 16) == 0xA9FE) continue;
    char text[INET_ADDRSTRLEN] = {};
    if (::inet_ntop(AF_INET, &in->sin_addr, text, sizeof(text)) != nullptr) {
      out.emplace_back(text);
    }
  }
  ::freeifaddrs(list);
  return out;
}

auto KernelNetworksOf(const std::string& interface)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  ifaddrs* list = nullptr;
  if (::getifaddrs(&list) != 0) return out;
  for (auto* a = list; a != nullptr; a = a->ifa_next) {
    if (a->ifa_addr == nullptr || a->ifa_netmask == nullptr ||
        a->ifa_addr->sa_family != AF_INET || interface != a->ifa_name) {
      continue;
    }
    const auto* in = reinterpret_cast<const sockaddr_in*>(a->ifa_addr);
    const auto* mask = reinterpret_cast<const sockaddr_in*>(a->ifa_netmask);
    char text[INET_ADDRSTRLEN] = {};
    if (::inet_ntop(AF_INET, &in->sin_addr, text, sizeof(text)) == nullptr) {
      continue;
    }
    out.push_back(std::format(
        "{}/{}", text, __builtin_popcount(ntohl(mask->sin_addr.s_addr))));
  }
  ::freeifaddrs(list);
  return out;
}

namespace {

// `a.b.c.d/len` as host-order address and prefix length.
auto ParseNetwork(const std::string& text)
    -> std::optional<std::pair<std::uint32_t, int>> {
  const auto slash = text.find('/');
  if (slash == std::string::npos) return std::nullopt;
  in_addr addr{};
  if (::inet_pton(AF_INET, text.substr(0, slash).c_str(), &addr) != 1) {
    return std::nullopt;
  }
  const auto len_text = text.substr(slash + 1);
  if (len_text.empty() || len_text.size() > 2 ||
      len_text.find_first_not_of("0123456789") != std::string::npos) {
    return std::nullopt;
  }
  const int len = std::stoi(len_text);
  if (len < 1 || len > 32) return std::nullopt;
  return std::pair{ntohl(addr.s_addr), len};
}

}  // namespace

auto LanClash::Sentence() const -> std::string {
  return std::format(
      "the uplink {} got {} and {} has {}: both sides of this box are the "
      "same network, so the LAN and the way out do not work reliably. "
      "Move the LAN to a network the uplink does not use, for example "
      "`einheit-f set address {} 192.168.1.1/24` and a DHCP range in it "
      "(`set dhcp <zone> 192.168.1.100-192.168.1.199`); the console moves "
      "to the new address with it",
      uplink_interface, uplink_network, lan_interface, lan_network,
      lan_interface);
}

auto FindLanClash(
    std::string_view policy,
    const std::function<std::vector<std::string>(const std::string&)>&
        networks_of) -> std::optional<LanClash> {
  if (!networks_of) return std::nullopt;
  const auto zones = ListenZones(policy, 0);
  for (const auto& up : zones) {
    if (!up.uplink) continue;
    for (const auto& up_if : up.interfaces) {
      for (const auto& up_net : networks_of(up_if)) {
        const auto u = ParseNetwork(up_net);
        if (!u) continue;
        for (const auto& in : zones) {
          if (in.uplink) continue;
          for (const auto& in_if : in.interfaces) {
            for (const auto& in_net : networks_of(in_if)) {
              const auto l = ParseNetwork(in_net);
              if (!l) continue;
              // One network when they agree under the shorter prefix.
              const int len = std::min(u->second, l->second);
              const std::uint32_t mask = ~std::uint32_t{0} << (32 - len);
              if ((u->first & mask) == (l->first & mask)) {
                return LanClash{up_if, up_net, in_if, in_net};
              }
            }
          }
        }
      }
    }
  }
  return std::nullopt;
}

}  // namespace einheit::adapters::fw
