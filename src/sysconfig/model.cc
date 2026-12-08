/// @file model.cc
/// @brief Accessors over the system config model.

#include "f/sysconfig/model.h"

#include <algorithm>
#include <format>

#include "f/sysconfig/net.h"

namespace f::sysconfig {

auto SystemConfig::InterfacesInZone(const std::string& zone) const
    -> std::vector<const Interface*> {
  std::vector<const Interface*> out;
  if (zone.empty()) return out;
  for (const auto& iface : interfaces) {
    if (iface.zone == zone) out.push_back(&iface);
  }
  return out;
}

auto SystemConfig::InterfaceNamesInZone(
    const std::string& zone) const -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto* iface : InterfacesInZone(zone)) {
    out.push_back(iface->name);
  }
  return out;
}

auto SystemConfig::AllInterfaceNames() const
    -> std::vector<std::string> {
  std::vector<std::string> out;
  out.reserve(interfaces.size());
  for (const auto& iface : interfaces) out.push_back(iface.name);
  return out;
}

auto SystemConfig::FindZone(const std::string& name) const
    -> const Zone* {
  for (const auto& z : zones) {
    if (z.name == name) return &z;
  }
  return nullptr;
}

auto SystemConfig::FindInterface(const std::string& name) const
    -> const Interface* {
  for (const auto& i : interfaces) {
    if (i.name == name) return &i;
  }
  return nullptr;
}

auto SystemConfig::ZoneServesDhcp(const std::string& zone) const
    -> bool {
  if (zone.empty()) return false;
  return std::any_of(dhcp.begin(), dhcp.end(),
                     [&](const DhcpServer& d) {
                       return d.bind.zone == zone;
                     });
}

auto SystemConfig::ZoneServesDns(const std::string& zone) const
    -> bool {
  if (zone.empty()) return false;
  return std::any_of(dns.begin(), dns.end(),
                     [&](const DnsForwarder& d) {
                       return d.bind.zone == zone;
                     });
}

auto SystemConfig::ZoneServesNtp(const std::string& zone) const
    -> bool {
  if (zone.empty()) return false;
  return std::any_of(ntp.begin(), ntp.end(),
                     [&](const NtpService& n) {
                       return n.serve && n.bind.zone == zone;
                     });
}

auto SystemConfig::FindDhcp(const std::string& zone) const
    -> const DhcpServer* {
  for (const auto& d : dhcp) {
    if (d.bind.zone == zone) return &d;
  }
  return nullptr;
}

auto DhcpRange::Written() const -> std::string {
  return prefix.empty() ? start + "-" + end : prefix;
}

auto ParseDhcpRange(const std::string& text)
    -> std::expected<DhcpRange, std::string> {
  const auto first = text.find_first_not_of(" \t");
  const auto last = text.find_last_not_of(" \t");
  const auto t = first == std::string::npos
                     ? std::string()
                     : text.substr(first, last - first + 1);
  const auto refused = std::format(
      "{} is not a range of two IPv4 addresses or a prefix, like "
      "192.0.2.100-192.0.2.200 or 192.0.2.0/24",
      t);
  if (t.find('/') != std::string::npos) {
    auto p = ParseCidr4(t);
    if (!p) return std::unexpected(refused);
    // Without a network and a broadcast address a /31 leaves two
    // addresses and a /32 one, and the box needs one of them: no pool.
    if (p->bits > 30) {
      return std::unexpected(std::format(
          "{} is too small to hand addresses out of: a prefix needs "
          "to be /30 or wider",
          t));
    }
    if (p->addr != p->Network()) {
      return std::unexpected(std::format(
          "{} has host bits set: the network is {}/{}", t,
          FormatIpv4(p->Network()), p->bits));
    }
    return DhcpRange{FormatIpv4(p->Network() + 1),
                     FormatIpv4(p->Broadcast() - 1),
                     std::format("{}/{}", FormatIpv4(p->Network()),
                                 p->bits)};
  }
  const auto dash = t.find('-');
  if (dash == std::string::npos) return std::unexpected(refused);
  DhcpRange r{t.substr(0, dash), t.substr(dash + 1), ""};
  if (!ParseIpv4(r.start) || !ParseIpv4(r.end)) {
    return std::unexpected(refused);
  }
  return r;
}

auto ExpandDhcpPools(const std::vector<DhcpRange>& ranges,
                     const std::vector<std::uint32_t>& own)
    -> std::vector<DhcpRange> {
  std::vector<DhcpRange> out;
  for (const auto& r : ranges) {
    const auto lo = ParseIpv4(r.start);
    const auto hi = ParseIpv4(r.end);
    if (r.prefix.empty() || !lo || !hi) {
      out.push_back(r);
      continue;
    }
    std::vector<std::uint32_t> holes;
    for (auto a : own) {
      if (a >= *lo && a <= *hi) holes.push_back(a);
    }
    std::sort(holes.begin(), holes.end());
    holes.erase(std::unique(holes.begin(), holes.end()), holes.end());
    // 64 bits: the address after 255.255.255.254 must not wrap to 0.
    std::uint64_t from = *lo;
    for (auto h : holes) {
      if (from < h) {
        out.push_back({FormatIpv4(static_cast<std::uint32_t>(from)),
                       FormatIpv4(h - 1), ""});
      }
      from = std::uint64_t{h} + 1;
    }
    if (from <= *hi) {
      out.push_back({FormatIpv4(static_cast<std::uint32_t>(from)),
                     FormatIpv4(*hi), ""});
    }
  }
  return out;
}

auto DhcpServer::Ranges() const -> std::vector<DhcpRange> {
  std::vector<DhcpRange> out;
  if (!range_start.empty() || !range_end.empty()) {
    out.push_back({range_start, range_end, range_prefix});
  }
  out.insert(out.end(), more_ranges.begin(), more_ranges.end());
  return out;
}

auto SystemConfig::OwnAddressesInZone(const std::string& zone) const
    -> std::vector<std::uint32_t> {
  std::vector<std::uint32_t> out;
  for (const auto* i : InterfacesInZone(zone)) {
    if (i->mode != AddressMode::kStatic) continue;
    if (auto p = ParseCidr4(i->address)) out.push_back(p->addr);
  }
  return out;
}

auto SystemConfig::Handout(const DhcpServer& d) const -> DhcpHandout {
  DhcpHandout out;
  const auto& zone = d.bind.zone;
  for (const auto* i : InterfacesInZone(zone)) {
    if (i->mode != AddressMode::kStatic) continue;
    auto p = ParseCidr4(i->address);
    if (!p) continue;
    out.served = true;
    out.address = i->address.substr(0, i->address.find('/'));
    out.subnet =
        std::format("{}/{}", FormatIpv4(p->Network()), p->bits);
    out.netmask = p->Netmask();
    break;
  }
  if (!out.served) return out;
  out.pools = ExpandDhcpPools(d.Ranges(), OwnAddressesInZone(zone));
  out.gateway_is_box = d.gateway.empty();
  out.gateway = d.gateway.empty() ? out.address : d.gateway;
  if (!d.dns_servers.empty()) {
    out.dns = d.dns_servers;
  } else if (ZoneServesDns(zone)) {
    out.dns = {out.address};
    out.dns_is_box = true;
  }
  if (!d.ntp_servers.empty()) {
    out.ntp = d.ntp_servers;
  } else if (ZoneServesNtp(zone)) {
    out.ntp = {out.address};
    out.ntp_is_box = true;
  }
  return out;
}

auto SystemConfig::ZoneHasDnsmasqService(
    const std::string& zone) const -> bool {
  return ZoneServesDhcp(zone) || ZoneServesDns(zone);
}

auto SystemConfig::ZoneHasService(const std::string& zone) const
    -> bool {
  if (zone.empty()) return false;
  if (ZoneHasDnsmasqService(zone)) return true;
  // Only a serving NTP entry places anything in a zone. A client-only
  // entry has no placement at all, so counting it here would bring
  // dnsmasq up on a zone nobody asked to be served.
  return std::any_of(ntp.begin(), ntp.end(),
                     [&](const NtpService& n) {
                       return n.serve && n.bind.zone == zone;
                     });
}

auto SystemConfig::StanceOf(const Interface& iface) const
    -> Ipv6Stance {
  const auto* z = FindZone(iface.zone);
  return z != nullptr ? z->ipv6 : Ipv6Stance::kOff;
}

auto SystemConfig::AnyZoneWantsIpv6() const -> bool {
  return std::any_of(zones.begin(), zones.end(), [](const Zone& z) {
    return z.ipv6 != Ipv6Stance::kOff;
  });
}

auto SystemConfig::ExternalInterfaceNames() const
    -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& i : interfaces) {
    if (i.addressing == Addressing::kExternal) out.push_back(i.name);
  }
  return out;
}

auto SystemConfig::OwnedInterfaceNames() const
    -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& i : interfaces) {
    if (i.addressing == Addressing::kOwned) out.push_back(i.name);
  }
  return out;
}

auto SystemConfig::AnyExternal() const -> bool {
  return std::any_of(interfaces.begin(), interfaces.end(),
                     [](const Interface& i) {
                       return i.addressing == Addressing::kExternal;
                     });
}

namespace {

auto JoinNames(const std::vector<std::string>& v) -> std::string {
  std::string out;
  for (const auto& n : v) {
    if (!out.empty()) out += ", ";
    out += n;
  }
  return out;
}

}  // namespace

auto DescribeAddressing(const SystemConfig& cfg)
    -> AddressingStatement {
  AddressingStatement s;
  s.external = cfg.ExternalInterfaceNames();
  s.owned = cfg.OwnedInterfaceNames();
  if (s.external.empty() && s.owned.empty()) {
    // Nothing to count, so the document's own word is the answer.
    s.mode = AddressingName(cfg.addressing);
  } else if (s.external.empty()) {
    s.mode = "f";
  } else if (s.owned.empty()) {
    s.mode = "external";
  } else {
    s.mode = "mixed";
  }

  if (!s.external.empty()) {
    s.host_owns = std::format(
        "addressing is EXTERNAL on {}: this host's own network "
        "configuration (netplan, cloud-init, NetworkManager, "
        "ifupdown) owns their names, addresses, MTU, routes and IPv6 "
        "autoconfiguration. f writes no networkd unit for them and "
        "runs no networkctl against them",
        JoinNames(s.external));
  }
  if (cfg.addressing == Addressing::kExternal) {
    if (!s.host_owns.empty()) s.host_owns += "; ";
    s.host_owns +=
        "the hostname and timezone are the host's too, and f runs no "
        "hostnamectl or timedatectl";
  }

  s.f_owns =
      "f owns which zone each interface is in, the firewall attached "
      "to those zones, the IPv4 forwarding floor (fd raises "
      "net.ipv4.ip_forward only while it is filtering), IPv6 "
      "forwarding, and any dhcp, dns or ntp service bound to a zone";
  if (!s.owned.empty()) {
    s.f_owns += std::format(
        "; on {} it also owns the name pinning, addresses, routes and "
        "IPv6 stance, through the networkd units it generates",
        JoinNames(s.owned));
  }
  return s;
}

auto AddressingName(Addressing a) -> std::string {
  return a == Addressing::kExternal ? "external" : "f";
}

auto Diagnostic::Format() const -> std::string {
  const char* level = severity == Severity::kError ? "error"
                                                   : "warning";
  std::string head;
  if (span.line > 0) {
    head = std::format("{}[{}]: {}:{}: {}", level, code, span.line,
                       span.column, message);
  } else {
    head = std::format("{}[{}]: {}", level, code, message);
  }
  if (!hint.empty()) head += std::format("\n  hint: {}", hint);
  return head;
}

auto ValidationResult::HasErrors() const -> bool {
  return std::any_of(diagnostics.begin(), diagnostics.end(),
                     [](const Diagnostic& d) {
                       return d.severity == Severity::kError;
                     });
}

auto ValidationResult::Errors() const -> std::vector<Diagnostic> {
  std::vector<Diagnostic> out;
  for (const auto& d : diagnostics) {
    if (d.severity == Severity::kError) out.push_back(d);
  }
  return out;
}

auto AddressModeName(AddressMode m) -> std::string {
  switch (m) {
    case AddressMode::kStatic:
      return "static";
    case AddressMode::kDhcpClient:
      return "dhcp";
    case AddressMode::kUnconfigured:
      break;
  }
  return "none";
}

auto Ipv6StanceName(Ipv6Stance s) -> std::string {
  switch (s) {
    case Ipv6Stance::kRouterAdvertise:
      return "ra";
    case Ipv6Stance::kFull:
      return "full";
    case Ipv6Stance::kOff:
      break;
  }
  return "off";
}

}  // namespace f::sysconfig
