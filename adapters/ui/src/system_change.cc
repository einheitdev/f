/// @file system_change.cc
/// @brief `system.yaml` through the change pipeline. See
/// system_change.h.

#include "adapters/fw/system_change.h"

#include <arpa/inet.h>

#include <unistd.h>

#include <algorithm>
#include <filesystem>
#include <format>
#include <fstream>
#include <set>
#include <sstream>
#include <utility>

#include "adapters/fw/metrics_view.h"
#include "f/sysconfig/artifact.h"
#include "f/sysconfig/edit.h"
#include "f/sysconfig/net.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/validate.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace fs = std::filesystem;
namespace sc = ::f::sysconfig;

// The candidate keys f-confd's backend reads (f/confd/system_backend.h:
// kConfigKey, kForceKey). Spelt here so this file needs no daemon
// header; test_ui_system_change holds the two together.
constexpr const char* kConfigKey = "system.config";
// f-confd's verb that takes the configuration as text
// (f/confd/system_verbs.h).
constexpr const char* kStageVerb = "stage_system";
constexpr const char* kForceKey = "system.force";

auto ReadFile(const fs::path& p) -> std::string {
  std::ifstream in(p, std::ios::binary);
  if (!in) return {};
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

// Written beside the file and renamed over it: a reader never sees
// half of one.
auto WriteFile(const fs::path& p, const std::string& text) -> bool {
  std::error_code ec;
  fs::create_directories(p.parent_path(), ec);
  const auto tmp = p.string() + ".tmp";
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out << text;
    if (!out) return false;
  }
  fs::rename(tmp, p, ec);
  return !ec;
}

auto SafeName(const std::string& s) -> std::string {
  std::string out;
  for (const unsigned char c : s) {
    out.push_back(std::isalnum(c) != 0 || c == '-' || c == '_' ? c : '_');
  }
  return out.empty() ? std::string("_") : out;
}

auto Str(const json& j, const char* key) -> std::string {
  const auto it = j.find(key);
  if (it == j.end()) return {};
  if (it->is_string()) return it->get<std::string>();
  if (it->is_number_integer()) return std::to_string(it->get<int64_t>());
  return {};
}

auto Names(const json& op) -> std::vector<std::string> {
  std::vector<std::string> out;
  std::set<std::string> seen;
  const auto it = op.find("ifaces");
  if (it != op.end() && it->is_array()) {
    for (const auto& n : *it) {
      if (n.is_string() && seen.insert(n.get<std::string>()).second) {
        out.push_back(n.get<std::string>());
      }
    }
  }
  if (const auto one = Str(op, "iface"); !one.empty() &&
                                         seen.insert(one).second) {
    out.push_back(one);
  }
  return out;
}

auto Listed(const std::vector<std::string>& names) -> std::string {
  std::string out;
  for (size_t i = 0; i < names.size(); ++i) {
    if (i == 6) {
      out += std::format(" and {} more", names.size() - i);
      break;
    }
    out += (out.empty() ? "" : ", ") + names[i];
  }
  return out;
}

// Why `address` is not something an interface can be given, or empty.
auto AddressRefusal(const std::string& address) -> std::string {
  if (address == "dhcp" || address == "none") return {};
  if (address.empty()) {
    return "an address with its prefix length (10.0.0.1/24), dhcp, or "
           "none";
  }
  if (address.find('/') == std::string::npos) {
    return std::format(
        "'{}' needs its prefix length, like {}/24: the box has to know "
        "which network the address is on",
        address, address);
  }
  if (!sc::ParseCidr4(address) && !sc::ParseCidr6(address)) {
    return std::format("'{}' is not an IPv4 or IPv6 address with a prefix "
                       "length",
                       address);
  }
  return {};
}

auto IsIpv6(const std::string& s) -> bool {
  in6_addr a{};
  return inet_pton(AF_INET6, s.c_str(), &a) == 1;
}

// A name of letters, digits, `-`, `_` and dots, with no empty part:
// the shape of a host name and of a port's name.
auto IsDottedName(std::string_view s) -> bool {
  if (s.empty() || s.size() > 63 || s.front() == '-' || s.back() == '-') {
    return false;
  }
  for (const char c : s) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                    c == '.';
    if (!ok) return false;
  }
  return s.find("..") == std::string_view::npos && s.front() != '.' &&
         s.back() != '.';
}

// A host name (labels joined by dots) or an IPv4 or IPv6 address:
// what a collector or a time server is named by. Nothing else, so no
// word of a form reaches a generated file that is not one.
auto IsHostOrAddress(const std::string& s) -> bool {
  if (s.empty() || s.size() > 253) return false;
  if (sc::ParseIpv4(s) || IsIpv6(s)) return true;
  if (s.find(':') != std::string::npos) return false;
  return IsDottedName(s) && s.find('_') == std::string::npos;
}

// The words of a field that holds several values, however they are
// separated: spaces, commas or lines.
auto Words(const std::string& text) -> std::vector<std::string> {
  std::vector<std::string> out;
  std::string word;
  for (char c : text) {
    if (c == ' ' || c == ',' || c == '\n' || c == '\r' || c == '\t') {
      if (!word.empty()) out.push_back(std::move(word));
      word.clear();
    } else {
      word.push_back(c);
    }
  }
  if (!word.empty()) out.push_back(std::move(word));
  return out;
}

auto Joined(const std::vector<std::string>& words, const char* sep)
    -> std::string {
  std::string out;
  for (const auto& w : words) out += (out.empty() ? "" : sep) + w;
  return out;
}

// The options a form names, one per line as `<number> <value>`: the
// number and everything after it. A line that is not that is said.
auto OptionLines(const std::string& text)
    -> std::expected<std::vector<std::pair<int, std::string>>,
                     std::string> {
  std::vector<std::pair<int, std::string>> out;
  std::istringstream lines(text);
  for (std::string line; std::getline(lines, line);) {
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) {
      line.pop_back();
    }
    const auto first = line.find_first_not_of(" \t");
    if (first == std::string::npos) continue;
    line = line.substr(first);
    const auto gap = line.find_first_of(" \t");
    const auto code = line.substr(0, gap);
    auto value = gap == std::string::npos
                     ? std::string()
                     : line.substr(line.find_first_not_of(" \t", gap));
    if (code.empty() || code.size() > 3 ||
        code.find_first_not_of("0123456789") != std::string::npos ||
        value.empty()) {
      return std::unexpected(std::format(
          "'{}' is not an option: a number and its value, like "
          "66 10.9.0.5", line));
    }
    out.emplace_back(std::stoi(code), std::move(value));
  }
  return out;
}

// One edit of a DHCP server made, with the CLI command that makes it.
struct DhcpStep {
  std::expected<std::string, std::string> edited;
  std::string cli;
};

// `{"op": "dhcp", "zone": ...}` with every field of the form: the
// server as it should be. Only what differs from the document is
// edited, each with the verb the CLI has for it, so the candidate's
// change list reads as the commands that make the same change.
auto EditDhcpServer(const json& op, SystemEdit out)
    -> std::expected<SystemEdit, std::string> {
  const auto zone = Str(op, "zone");
  if (zone.empty()) return std::unexpected(std::string("which zone?"));
  const auto ranges = Words(Str(op, "ranges"));
  if (ranges.empty()) {
    return std::unexpected(std::string(
        "a DHCP server needs a range to hand addresses out of, like "
        "10.9.0.100-10.9.0.200 or 10.9.0.0/24"));
  }
  const auto lease = Str(op, "lease");
  const auto was = sc::ParseSystemConfigString(out.document);
  const sc::DhcpServer* old = was ? was->FindDhcp(zone) : nullptr;
  const sc::DhcpServer blank;
  const auto& now = old != nullptr ? *old : blank;
  std::vector<std::string> said;

  auto apply = [&out](std::expected<std::string, std::string> edited,
                      std::string cli)
      -> std::expected<void, std::string> {
    if (!edited) return std::unexpected(edited.error());
    out.document = std::move(*edited);
    out.cli.push_back(std::move(cli));
    return {};
  };

  std::vector<std::string> have;
  for (const auto& r : now.Ranges()) have.push_back(r.Written());
  const bool lease_differs =
      !lease.empty() && (old == nullptr ||
                         sc::ParseSeconds(lease) != now.lease_seconds);
  if (old == nullptr || have != ranges || lease_differs) {
    const auto text = Joined(ranges, ",");
    if (auto r = apply(
            sc::SetDhcpRanges(out.document, zone, ranges,
                              lease_differs ? lease : std::string()),
            std::format("einheit-f set dhcp {} {}{}", zone, text,
                        lease_differs ? " " + lease : std::string()));
        !r) {
      return std::unexpected(r.error());
    }
    said.push_back(std::format("range {}{}", Joined(ranges, ", "),
                               lease_differs ? ", lease " + lease
                                             : std::string()));
  }

  struct Field {
    sc::DhcpKey key;
    const char* verb;
    const char* what;
    std::vector<std::string> want;
    std::vector<std::string> have;
  };
  const auto one = [](const std::string& v) {
    return v.empty() ? std::vector<std::string>{}
                     : std::vector<std::string>{v};
  };
  const bool want_static = Str(op, "static_only") == "true" ||
                           Str(op, "static_only") == "on";
  const std::vector<Field> fields = {
      {sc::DhcpKey::kGateway, "gateway", "gateway",
       Words(Str(op, "gateway")), one(now.gateway)},
      {sc::DhcpKey::kDnsServers, "dns", "DNS servers",
       Words(Str(op, "dns")), now.dns_servers},
      {sc::DhcpKey::kNtpServers, "ntp", "NTP servers",
       Words(Str(op, "ntp")), now.ntp_servers},
      {sc::DhcpKey::kDomain, "domain", "domain",
       Words(Str(op, "domain")), one(now.domain)},
      {sc::DhcpKey::kSearch, "search", "search list",
       Words(Str(op, "search")), now.search},
      {sc::DhcpKey::kStaticOnly, "static-only", "reserved devices only",
       want_static ? std::vector<std::string>{"on"}
                   : std::vector<std::string>{},
       now.static_only ? std::vector<std::string>{"on"}
                       : std::vector<std::string>{}},
  };
  for (const auto& f : fields) {
    if (f.want == f.have) continue;
    const bool is_static = f.key == sc::DhcpKey::kStaticOnly;
    const auto words = is_static && f.want.empty()
                           ? std::string("off") : Joined(f.want, " ");
    if (auto r = apply(
            sc::SetDhcpKey(out.document, zone, f.key, f.want),
            std::format("einheit-f set dhcp {} {}{}", f.verb, zone,
                        words.empty() ? std::string() : " " + words));
        !r) {
      return std::unexpected(r.error());
    }
    said.push_back(f.want.empty() && !is_static
                       ? std::format("{} back to the default", f.what)
                       : std::format("{} {}", f.what,
                                     is_static ? words
                                               : Joined(f.want, ", ")));
  }

  const auto wanted = OptionLines(Str(op, "options"));
  if (!wanted) return std::unexpected(wanted.error());
  for (const auto& [code, value] : *wanted) {
    bool same = false;
    for (const auto& o : now.options) {
      same = same || (o.code == code && o.value == value);
    }
    if (same) continue;
    if (auto r = apply(
            sc::SetDhcpOption(out.document, zone, code, value),
            std::format("einheit-f set dhcp option {} {} {}", zone, code,
                        value));
        !r) {
      return std::unexpected(r.error());
    }
    said.push_back(std::format("option {} {}", code, value));
  }
  for (const auto& o : now.options) {
    bool kept = false;
    for (const auto& [code, value] : *wanted) kept = kept || code == o.code;
    if (kept) continue;
    if (auto r = apply(
            sc::ClearDhcpOption(out.document, zone, o.code),
            std::format("einheit-f no dhcp option {} {}", zone, o.code));
        !r) {
      return std::unexpected(r.error());
    }
    said.push_back(std::format("no option {}", o.code));
  }

  if (said.empty()) {
    return std::unexpected(std::string(
        "nothing differs from what the configuration already says"));
  }
  out.summary = std::format("DHCP on {}: {}", zone, Joined(said, "; "));
  return out;
}

// `{"op": "reservation", "mac", "address", "hostname", "was"}`: a
// device's address, new or changed. `was` is the MAC the entry had
// when its form was opened: an entry whose MAC changed, or whose
// name was taken away, is removed and written again, because the
// edit in place keeps a name it is not given.
auto EditReservation(const json& op, SystemEdit out)
    -> std::expected<SystemEdit, std::string> {
  const auto mac = sc::NormalizeMac(Str(op, "mac"));
  const auto address = Str(op, "address");
  const auto hostname = Str(op, "hostname");
  const auto previous = sc::NormalizeMac(Str(op, "was"));
  if (!sc::IsMacAddress(mac)) {
    return std::unexpected(std::format(
        "'{}' is not a MAC address, like 52:54:00:f1:00:aa",
        Str(op, "mac")));
  }
  const auto ip = sc::ParseIpv4(address);
  if (!ip) {
    return std::unexpected(
        std::format("'{}' is not an IPv4 address", address));
  }
  if (!hostname.empty() && !sc::IsDhcpHostname(hostname)) {
    return std::unexpected(std::format(
        "'{}' is not a hostname: letters, digits, - and _", hostname));
  }
  const auto was = sc::ParseSystemConfigString(out.document);
  if (!was) {
    return std::unexpected(
        std::string("the configuration does not parse"));
  }
  // The server whose segment holds the address: a reservation is in
  // the server it comes out of, and nobody has to say which.
  std::string zone;
  for (const auto& d : was->dhcp) {
    const auto hand = was->Handout(d);
    const auto net = sc::ParseCidr4(hand.subnet);
    if (hand.served && net && net->Contains(*ip)) zone = d.bind.zone;
  }
  if (zone.empty()) {
    return std::unexpected(std::format(
        "{} is on no segment a DHCP server here serves", address));
  }
  bool rewrite = !previous.empty() && previous != mac;
  for (const auto& d : was->dhcp) {
    for (const auto& r : d.reservations) {
      if (r.mac != (previous.empty() ? mac : previous)) continue;
      // Taken out of another zone's server, or its name taken away.
      rewrite = rewrite || d.bind.zone != zone ||
                (hostname.empty() && !r.hostname.empty());
    }
  }
  if (rewrite) {
    const auto gone = previous.empty() ? mac : previous;
    auto cleared = sc::ClearDhcpReservation(out.document, gone);
    if (cleared) {
      out.document = std::move(*cleared);
      out.cli.push_back("einheit-f no reservation " + gone);
    }
  }
  auto edited =
      sc::SetDhcpReservation(out.document, zone, mac, address, hostname);
  if (!edited) return std::unexpected(edited.error());
  out.document = std::move(*edited);
  out.cli.push_back(std::format(
      "einheit-f set reservation {} {}{}", mac, address,
      hostname.empty() ? std::string() : " " + hostname));
  out.summary = std::format(
      "reservation: {} keeps {}{}", mac, address,
      hostname.empty() ? std::string() : " (" + hostname + ")");
  return out;
}

}  // namespace

auto ParseConfdReply(std::string_view body) -> json {
  json out = json::object();
  std::istringstream lines{std::string(body)};
  for (std::string line; std::getline(lines, line);) {
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) {
      line.pop_back();
    }
    if (line.find('=') == std::string::npos) continue;
    // Several `key=value` on one line when every word is one; a value
    // that is a phrase otherwise.
    std::vector<std::string> words;
    std::istringstream ws(line);
    bool all = true;
    for (std::string w; ws >> w;) {
      all = all && w.find('=') != std::string::npos && w.front() != '=';
      words.push_back(std::move(w));
    }
    if (all) {
      for (const auto& w : words) {
        const auto eq = w.find('=');
        out[w.substr(0, eq)] = w.substr(eq + 1);
      }
    } else {
      const auto eq = line.find('=');
      out[line.substr(0, eq)] = line.substr(eq + 1);
    }
  }
  return out;
}

auto EditSystem(std::string_view document, const json& op,
                const std::function<std::string(const std::string&)>& mac_of)
    -> std::expected<SystemEdit, std::string> {
  const auto what = Str(op, "op");
  SystemEdit out;
  out.document = std::string(document);
  auto seed_of = [&mac_of](const std::string& iface) {
    sc::InterfaceSeed seed;
    if (mac_of) seed.mac = mac_of(iface);
    return seed;
  };
  if (what == "address") {
    const auto ifaces = Names(op);
    // A form says how the port gets its address (`mode`) and, for
    // static, which; a caller may also say `dhcp` or `none` outright.
    const auto mode = Str(op, "mode");
    const auto address = mode == "dhcp" || mode == "none"
                             ? mode : Str(op, "address");
    if (ifaces.empty()) return std::unexpected(std::string("which port?"));
    if (const auto why = AddressRefusal(address); !why.empty()) {
      return std::unexpected(why);
    }
    if (ifaces.size() > 1 && address != "dhcp" && address != "none") {
      return std::unexpected(std::string(
          "one address goes on one port: several ports can be set to "
          "dhcp or to none together, not to the same address"));
    }
    // The form also says the port's default gateway (`gateway`, empty
    // for none), which only a static address has. A caller that does
    // not name the key leaves the gateway alone, as `set address`
    // does.
    //
    // Only a static address has one: a DHCP port is told its router by
    // the lease. A form that changes a port to DHCP or to no address
    // still carries the gateway its field held, and that is not asked
    // for: the port's gateway goes with its static address.
    const bool says_gateway = op.contains("gateway");
    const bool is_static = address != "dhcp" && address != "none";
    const auto gateway = is_static ? Str(op, "gateway") : std::string();
    std::vector<std::string> said;
    for (const auto& iface : ifaces) {
      // What the CLI takes for the same edit. On a port with an
      // address of each family `no address <iface>` is refused until
      // it names one, and what this form removes is the IPv4 one.
      std::string clear = "einheit-f no address " + iface;
      std::string old_gateway;
      bool same_address = false;
      if (auto was = sc::ParseSystemConfigString(out.document)) {
        const auto* i = was->FindInterface(iface);
        if (i != nullptr) {
          old_gateway = i->gateway;
          same_address =
              is_static && i->mode == sc::AddressMode::kStatic &&
              (address == i->address || address == i->address6);
          if (address == "none" && !i->address.empty() &&
              !i->address6.empty()) {
            clear += " " + i->address;
          }
        }
      }
      auto no_gateway = [&]() -> std::optional<std::string> {
        auto edited = sc::ClearInterfaceGateway(out.document, iface);
        if (!edited) return edited.error();
        out.document = std::move(*edited);
        out.cli.push_back("einheit-f no gateway " + iface);
        return std::nullopt;
      };
      // A gateway does not outlive the static address it was a
      // neighbour of: it goes first, so the address edit is judged
      // without it.
      if (says_gateway && !is_static && !old_gateway.empty()) {
        if (const auto why = no_gateway()) return std::unexpected(*why);
      }
      // A form that only changes the gateway leaves the address line
      // as it is.
      if (!(says_gateway && same_address)) {
        auto edited = address == "none"
                          ? sc::ClearInterfaceAddress(out.document, iface)
                          : sc::SetInterfaceAddress(out.document, iface,
                                                    address, seed_of(iface));
        if (!edited) return std::unexpected(edited.error());
        out.document = std::move(*edited);
        out.cli.push_back(address == "none"
                              ? clear
                              : std::format("einheit-f set address {} {}",
                                            iface, address));
        if (said.empty()) {
          said.push_back(address == "none" ? std::string("no address")
                                           : "address " + address);
        }
      }
      if (says_gateway && is_static && gateway != old_gateway) {
        if (gateway.empty()) {
          if (const auto why = no_gateway()) return std::unexpected(*why);
          said.push_back("no gateway");
        } else {
          auto edited =
              sc::SetInterfaceGateway(out.document, iface, gateway);
          if (!edited) return std::unexpected(edited.error());
          out.document = std::move(*edited);
          out.cli.push_back(std::format("einheit-f set gateway {} {}",
                                        iface, gateway));
          said.push_back("gateway " + gateway);
        }
      }
    }
    if (said.empty()) {
      return std::unexpected(std::format(
          "nothing to change: {} has that address{} already",
          Listed(ifaces), gateway.empty() ? "" : " and that gateway"));
    }
    out.ifaces = ifaces;
    out.summary = std::format("{}: {}", Listed(ifaces), Joined(said, ", "));
    return out;
  }
  if (what == "zone") {
    const auto ifaces = Names(op);
    const auto zone = Str(op, "zone");
    if (ifaces.empty()) return std::unexpected(std::string("which port?"));
    for (const auto& iface : ifaces) {
      auto edited = zone.empty()
                        ? sc::ClearInterfaceZone(out.document, iface)
                        : sc::SetInterfaceZone(out.document, iface, zone,
                                               seed_of(iface));
      if (!edited) return std::unexpected(edited.error());
      out.document = std::move(*edited);
      out.cli.push_back(
          zone.empty() ? "einheit-f no interface zone " + iface
                       : std::format("einheit-f set interface zone {} {}",
                                     iface, zone));
    }
    out.ifaces = ifaces;
    out.summary = zone.empty()
                      ? std::format("{}: in no service zone", Listed(ifaces))
                      : std::format("{}: service zone {}", Listed(ifaces),
                                    zone);
    return out;
  }
  if (what == "vlan") {
    const auto name = Str(op, "name");
    const auto parent = Str(op, "parent");
    const auto id = Str(op, "id");
    if (name.empty() || parent.empty()) {
      return std::unexpected(std::string(
          "a VLAN sub-interface needs a name and the port it rides on"));
    }
    if (id.empty() || id.size() > 4 ||
        id.find_first_not_of("0123456789") != std::string::npos) {
      return std::unexpected(std::string(
          "a VLAN id is a number from 1 to 4094"));
    }
    auto edited = sc::SetVlan(out.document, name, parent, std::stoi(id));
    if (!edited) return std::unexpected(edited.error());
    out.document = std::move(*edited);
    out.cli.push_back(std::format("einheit-f set vlan {} parent {} id {}",
                                  name, parent, id));
    out.ifaces = {name, parent};
    out.summary = std::format("new VLAN sub-interface {}: vlan {} on {}",
                              name, id, parent);
    return out;
  }
  if (what == "new_zone") {
    const auto name = Str(op, "name");
    if (name.empty()) {
      return std::unexpected(std::string("the zone needs a name"));
    }
    auto edited = sc::SetZone(out.document, name);
    if (!edited) return std::unexpected(edited.error());
    out.document = std::move(*edited);
    out.cli.push_back("einheit-f set zone " + name);
    out.summary = "new service zone " + name;
    return out;
  }
  if (what == "dhcp") return EditDhcpServer(op, std::move(out));
  if (what == "dhcp_off") {
    const auto zone = Str(op, "zone");
    if (zone.empty()) return std::unexpected(std::string("which zone?"));
    auto edited = sc::ClearDhcpServer(out.document, zone);
    if (!edited) return std::unexpected(edited.error());
    out.document = std::move(*edited);
    out.cli.push_back("einheit-f no dhcp " + zone);
    out.summary = std::format(
        "no DHCP server on {} (its reservations go with it)", zone);
    return out;
  }
  if (what == "reservation") return EditReservation(op, std::move(out));
  if (what == "reservation_off") {
    const auto mac = sc::NormalizeMac(Str(op, "mac"));
    if (!sc::IsMacAddress(mac)) {
      return std::unexpected(std::string("which device?"));
    }
    auto edited = sc::ClearDhcpReservation(out.document, mac);
    if (!edited) return std::unexpected(edited.error());
    out.document = std::move(*edited);
    out.cli.push_back("einheit-f no reservation " + mac);
    out.summary = std::format("no reservation for {}", mac);
    return out;
  }
  // -- the services with a page each: one edit, by the function the
  //    CLI verb of the same name uses, and refused when it would
  //    change nothing --
  const auto done = [&](std::expected<std::string, std::string> edited,
                        std::string cli, std::string summary)
      -> std::expected<SystemEdit, std::string> {
    if (!edited) return std::unexpected(edited.error());
    if (*edited == out.document) {
      return std::unexpected(std::format(
          "nothing to change: the configuration already says {}",
          summary));
    }
    out.document = std::move(*edited);
    out.cli.push_back(std::move(cli));
    out.summary = std::move(summary);
    return out;
  };
  if (what == "dns" || what == "dns_off") {
    const auto zone = Str(op, "zone");
    if (zone.empty()) return std::unexpected(std::string("which zone?"));
    if (what == "dns_off") {
      return done(sc::ClearDnsForwarder(out.document, zone),
                  "einheit-f no dns " + zone,
                  std::format("no DNS forwarder on {}", zone));
    }
    const auto upstreams = Words(Str(op, "upstreams"));
    for (const auto& u : upstreams) {
      if (!sc::ParseIpv4(u) && !IsIpv6(u)) {
        return std::unexpected(std::format(
            "'{}' is not an address: an upstream resolver is named by "
            "its IPv4 or IPv6 address",
            u));
      }
    }
    // Back to the system resolver: `set dns <zone>` with no upstream
    // leaves a forwarder that names some as it is, so the forwarder is
    // taken out and declared again, as it is done at the CLI.
    if (upstreams.empty()) {
      const auto was = sc::ParseSystemConfigString(out.document);
      bool names_some = false;
      if (was) {
        for (const auto& d : was->dns) {
          names_some = names_some ||
                       (d.bind.zone == zone && !d.upstreams.empty());
        }
      }
      if (names_some) {
        auto cleared = sc::ClearDnsForwarder(out.document, zone);
        if (!cleared) return std::unexpected(cleared.error());
        auto again = sc::SetDnsForwarder(*cleared, zone, {});
        if (!again) return std::unexpected(again.error());
        out.cli.push_back("einheit-f no dns " + zone);
        return done(std::move(again), "einheit-f set dns " + zone,
                    std::format("DNS forwarded for {}, to the system "
                                "resolver",
                                zone));
      }
    }
    return done(
        sc::SetDnsForwarder(out.document, zone, upstreams),
        std::format("einheit-f set dns {}{}{}", zone,
                    upstreams.empty() ? "" : " ", Joined(upstreams, " ")),
        std::format("DNS forwarded for {}, to {}", zone,
                    upstreams.empty() ? std::string("the system resolver")
                                      : Joined(upstreams, ", ")));
  }
  if (what == "dns_host" || what == "dns_host_off") {
    const auto name = Str(op, "name");
    if (what == "dns_host_off") {
      return done(sc::ClearDnsHost(out.document, name),
                  "einheit-f no dns host " + name,
                  std::format("{} is no longer answered here", name));
    }
    const auto address = Str(op, "address");
    // A sheet that renames a record takes the old name out in the same
    // edit: one name, where there was one.
    const auto was = Str(op, "was");
    if (!was.empty() && was != name) {
      auto cleared = sc::ClearDnsHost(out.document, was);
      if (!cleared) return std::unexpected(cleared.error());
      auto renamed = sc::SetDnsHost(*cleared, name, address);
      if (!renamed) return std::unexpected(renamed.error());
      out.cli.push_back("einheit-f no dns host " + was);
      return done(std::move(renamed),
                  std::format("einheit-f set dns host {} {}", name,
                              address),
                  std::format("{} is answered here with {} (was {})",
                              name, address, was));
    }
    return done(sc::SetDnsHost(out.document, name, address),
                std::format("einheit-f set dns host {} {}", name, address),
                std::format("{} is answered here with {}", name, address));
  }
  if (what == "ntp" || what == "ntp_off") {
    const auto zone = Str(op, "zone");
    if (zone.empty()) return std::unexpected(std::string("which zone?"));
    if (what == "ntp_off") {
      return done(sc::ClearNtp(out.document, zone),
                  "einheit-f no ntp " + zone,
                  std::format("no time service on {}", zone));
    }
    const auto upstreams = Words(Str(op, "upstreams"));
    for (const auto& u : upstreams) {
      if (!IsHostOrAddress(u)) {
        return std::unexpected(std::format(
            "'{}' is not a time server: a host name or an address", u));
      }
    }
    const auto serve_word = Str(op, "serve");
    const bool serve = serve_word == "true" || serve_word == "yes" ||
                       serve_word == "on";
    return done(
        sc::SetNtp(out.document, zone, upstreams, serve),
        std::format("einheit-f set ntp {}{}{}{}", zone,
                    serve ? " serve" : "", upstreams.empty() ? "" : " ",
                    Joined(upstreams, " ")),
        std::format("time on {}: learned from {}, {}", zone,
                    upstreams.empty() ? std::string("nowhere")
                                      : Joined(upstreams, ", "),
                    serve ? "served to the zone" : "not served"));
  }
  if (what == "route" || what == "route_off") {
    const auto to = Str(op, "to");
    if (!sc::ParseCidr4(to) && !sc::ParseCidr6(to)) {
      return std::unexpected(std::format(
          "'{}' is not a destination: a prefix with its length, like "
          "10.20.0.0/16 (0.0.0.0/0 is the default route)",
          to));
    }
    if (what == "route_off") {
      return done(sc::ClearRoute(out.document, to),
                  "einheit-f no route " + to,
                  std::format("no route to {}", to));
    }
    const auto via = Str(op, "via");
    if (!sc::ParseIpv4(via) && !IsIpv6(via)) {
      return std::unexpected(std::format(
          "'{}' is not a next hop: the address of the router that "
          "reaches {}",
          via, to));
    }
    const auto iface = Str(op, "interface");
    if (!iface.empty() && !IsDottedName(iface)) {
      return std::unexpected(
          std::format("'{}' is not the name of a port", iface));
    }
    const auto metric_word = Str(op, "metric");
    if (!metric_word.empty() &&
        (metric_word.size() > 6 ||
         metric_word.find_first_not_of("0123456789") != std::string::npos)) {
      return std::unexpected(
          std::format("metric '{}' is not a number", metric_word));
    }
    const int metric = metric_word.empty() ? 0 : std::stoi(metric_word);
    if (!iface.empty()) out.ifaces = {iface};
    return done(
        sc::SetRoute(out.document, to, via, iface, metric),
        std::format("einheit-f set route {} via {}{}{}", to, via,
                    iface.empty() ? std::string() : " interface " + iface,
                    metric == 0 ? std::string()
                                : std::format(" metric {}", metric)),
        std::format("route to {} via {}{}", to, via,
                    iface.empty() ? std::string() : " on " + iface));
  }
  if (what == "retention") {
    // logging.retention from Settings, Monitoring: each a number, or
    // empty for the default.
    const auto parsed = sc::ParseSystemConfigString(out.document);
    auto r = parsed ? parsed->retention : sc::LogRetention{};
    const std::pair<const char*, int*> keys[] = {
        {"journal_mb", &r.journal_mb}, {"journal_days", &r.journal_days},
        {"file_mb", &r.file_mb},       {"keep", &r.keep},
        {"history_mb", &r.history_mb}, {"snapshots", &r.snapshots}};
    std::string said;
    for (const auto& [key, field] : keys) {
      const auto v = Str(op, key);
      if (v.empty()) {
        *field = 0;
        continue;
      }
      if (v.size() > 6 || v.find_first_not_of("0123456789") !=
                              std::string::npos) {
        return std::unexpected(std::format("{} '{}' is not a number", key,
                                           v));
      }
      *field = std::stoi(v);
      said += std::format(" {} {}", key, v);
    }
    r.stated = true;
    return done(sc::SetLogRetention(out.document, r),
                "einheit-f set log retention" + said,
                "the logs' limits" + (said.empty() ? std::string(
                                                         " back to their "
                                                         "defaults")
                                                   : said));
  }
  if (what == "metrics") {
    // The words `set metrics` takes, from the Monitoring form.
    std::vector<std::string> words;
    for (const char* key : {"enabled", "port", "bind", "tls", "auth"}) {
      const auto v = Str(op, key);
      if (v.empty()) continue;
      words.push_back(key);
      words.push_back(v);
    }
    const auto parsed = sc::ParseSystemConfigString(out.document);
    auto m = parsed ? parsed->metrics : sc::MetricsConfig{};
    if (auto ok = ApplyMetricsWords(words, &m); !ok) {
      return std::unexpected(ok.error());
    }
    std::string said;
    for (const auto& w : words) said += " " + w;
    return done(sc::SetMetrics(out.document, m),
                "einheit-f set metrics" + said,
                std::format("metrics {} on port {}{}{}",
                            m.enabled ? "served" : "off", m.port,
                            m.tls ? ", https" : ", plain http",
                            m.auth ? ", with a password" : ""));
  }
  if (what == "log_remote" || what == "log_remote_off") {
    const auto host = Str(op, "host");
    if (!IsHostOrAddress(host)) {
      return std::unexpected(std::format(
          "'{}' is not a collector: a host name or an address", host));
    }
    if (what == "log_remote_off") {
      return done(sc::ClearLogRemote(out.document, host),
                  "einheit-f no log remote " + host,
                  std::format("the log is no longer copied to {}", host));
    }
    const auto port_word = Str(op, "port");
    if (!port_word.empty() &&
        (port_word.size() > 5 ||
         port_word.find_first_not_of("0123456789") != std::string::npos ||
         std::stoi(port_word) < 1 || std::stoi(port_word) > 65535)) {
      return std::unexpected(
          std::format("port '{}' is not from 1 to 65535", port_word));
    }
    const int port = port_word.empty() ? 514 : std::stoi(port_word);
    sc::LogTarget t;
    t.host = host;
    t.port = port;
    t.protocol = Str(op, "protocol").empty() ? "udp" : Str(op, "protocol");
    if (t.protocol != "udp" && t.protocol != "tcp" && t.protocol != "tls") {
      return std::unexpected(std::format(
          "'{}' is not a transport: udp, tcp or tls", t.protocol));
    }
    t.format = Str(op, "format").empty() ? "legacy" : Str(op, "format");
    // The streams: checkboxes stream_<name>, or a list.
    for (const char* st : sc::kLogStreams) {
      if (Str(op, (std::string("stream_") + st).c_str()) == "on") {
        t.streams.push_back(st);
      }
    }
    t.ca = Str(op, "ca");
    t.server_name = Str(op, "server_name");
    const auto rate_word = Str(op, "rate");
    if (!rate_word.empty()) {
      if (rate_word.size() > 6 ||
          rate_word.find_first_not_of("0123456789") != std::string::npos) {
        return std::unexpected(
            std::format("rate '{}' is not a number", rate_word));
      }
      t.rate = std::stoi(rate_word);
    }
    // A TLS collector keeps the CA it has unless a new one was given.
    if (t.protocol == "tls" && t.ca.empty()) {
      if (const auto cur = sc::ParseSystemConfigString(out.document)) {
        for (const auto& old : cur->log_targets) {
          if (old.host == host) t.ca = old.ca;
        }
      }
    }
    if (t.protocol != "tls") {
      t.ca.clear();
      t.server_name.clear();
    }
    std::string cli = std::format(
        "einheit-f set log remote {} port {} protocol {}", host, port,
        t.protocol);
    if (t.format != "legacy") cli += " format " + t.format;
    if (!t.streams.empty()) {
      std::string list;
      for (const auto& st : t.streams) list += (list.empty() ? "" : ",") + st;
      cli += " streams " + list;
    }
    if (t.rate != 0) cli += std::format(" rate {}", t.rate);
    return done(sc::SetLogRemote(out.document, t), cli,
                std::format("the log is copied to {}:{} over {}", host,
                            port, t.protocol));
  }
  // sshd's settings (f/sysconfig/ssh.h), from Settings, SSH. Each
  // field that is present is one `set ssh`; `ssh_release` gives sshd
  // back to the system.
  if (what == "ssh_release") {
    return done(sc::ClearSsh(out.document), "einheit-f no ssh",
                "SSH as the system has it: f no longer runs sshd");
  }
  if (what == "ssh") {
    std::string doc = out.document;
    std::vector<std::string> said;
    for (const auto* key : {"enabled", "port", "password", "root_login"}) {
      if (!op.contains(key)) continue;
      auto value = Str(op, key);
      std::string word = key;
      if (word == "root_login") word = "root-login";
      if (std::string(key) == "password" && value == "default") {
        auto edited = sc::SetSshSetting(doc, key, "");
        if (!edited) return std::unexpected(edited.error());
        doc = std::move(*edited);
        out.cli.push_back("einheit-f no ssh password");
        said.push_back("passwords as the default");
        continue;
      }
      auto edited = sc::SetSshSetting(doc, key, value);
      if (!edited) return std::unexpected(edited.error());
      doc = std::move(*edited);
      out.cli.push_back(std::format("einheit-f set ssh {} {}", word, value));
      said.push_back(std::format("{} {}", word, value));
    }
    if (said.empty()) {
      return std::unexpected(std::string("which SSH setting?"));
    }
    if (doc == out.document) {
      return std::unexpected(
          std::string("nothing to change: SSH already says that"));
    }
    out.document = std::move(doc);
    std::string summary = "SSH: ";
    for (std::size_t i = 0; i < said.size(); ++i) {
      summary += (i ? ", " : "") + said[i];
    }
    out.summary = summary;
    return out;
  }
  if (what == "replace") {
    // A part of the candidate taken back to what runs (the Changes
    // area's discard of one group): the document as the caller made
    // it, which still has to be one.
    const auto text = Str(op, "document");
    if (const auto parsed = sc::ParseSystemConfigString(text); !parsed) {
      return std::unexpected(std::format(
          "that would leave a system configuration that does not parse: "
          "{}",
          parsed.error().diagnostics.empty()
              ? std::string("no reason given")
              : parsed.error().diagnostics.front().Format()));
    }
    return done(std::string(text), "", Str(op, "what"));
  }
  if (what == "restore") {
    // The system configuration out of a backup, whole: the candidate
    // becomes that document. The caller has read the backup and joined
    // it to this box's hardware (`f/sysconfig/backup.h`); here it only
    // has to be a system configuration at all.
    const auto text = Str(op, "document");
    const auto parsed = sc::ParseSystemConfigString(text);
    if (!parsed) {
      return std::unexpected(std::format(
          "the backup's system configuration does not parse: {}",
          parsed.error().diagnostics.empty()
              ? std::string("no reason given")
              : parsed.error().diagnostics.front().Format()));
    }
    const auto from = Str(op, "from");
    return done(std::string(text), "einheit-f load config <file>",
                std::format("the system configuration of the backup{}",
                            from.empty() ? std::string() : " " + from));
  }
  return std::unexpected(std::string(
      "what should be changed: an address, a zone, a VLAN, a DHCP "
      "server, a reservation, a DNS forwarder, the time service, a "
      "route or a log collector?"));
}

auto CheckSystem(std::string_view document,
                 const ::f::sysconfig::FeatureSet* features) -> json {
  json diags = json::array();
  int errors = 0, warnings = 0;
  auto add = [&](const sc::Diagnostic& d) {
    const bool error = d.severity == sc::Severity::kError;
    (error ? errors : warnings)++;
    diags.push_back({{"code", d.code},
                     {"severity", error ? "error" : "warning"},
                     {"message", d.message},
                     {"hint", d.hint},
                     {"line", d.span.line}});
  };
  const auto parsed = sc::ParseSystemConfigString(document);
  if (!parsed) {
    for (const auto& d : parsed.error().diagnostics) add(d);
    if (errors == 0) {
      ++errors;
      diags.push_back({{"code", ""},
                       {"severity", "error"},
                       {"message", "the configuration does not parse"},
                       {"hint", ""},
                       {"line", 0}});
    }
    return {{"ok", false}, {"parses", false}, {"diagnostics", diags},
            {"errors", errors}, {"warnings", warnings}};
  }
  const auto result = features != nullptr
                          ? sc::ValidateOnBox(*parsed, *features)
                          : sc::Validate(*parsed);
  for (const auto& d : result.diagnostics) add(d);
  return {{"ok", errors == 0}, {"parses", true}, {"diagnostics", diags},
          {"errors", errors}, {"warnings", warnings}};
}

SystemChanges::SystemChanges(SystemFiles files, SystemDeps deps)
    : files_(std::move(files)), deps_(std::move(deps)) {}

auto SystemChanges::UserDir(const std::string& user) const -> std::string {
  return (fs::path(files_.state_dir) / "system" / SafeName(user)).string();
}

auto SystemChanges::HasCandidate(const std::string& user) const -> bool {
  std::error_code ec;
  return fs::exists(fs::path(UserDir(user)) / "system.yaml", ec);
}

auto SystemChanges::LiveText() const -> std::string {
  return ReadFile(files_.config_path);
}

auto SystemChanges::Unwritable() const -> std::string {
  std::error_code ec;
  if (!fs::exists(files_.config_path, ec)) {
    return std::format(
        "This box has no system configuration at {}, so there is nothing "
        "to change here. `f-sysconf` or the installer writes the first "
        "one.",
        files_.config_path);
  }
  // The file is f-confd's to write: an apply hands it the text
  // (`stage_system`). On a packaged box this process could not write
  // it, and is not asked to.
  return {};
}

auto SystemChanges::Text(const std::string& user) const -> std::string {
  std::lock_guard<std::mutex> lk(mu_);
  if (HasCandidate(user)) {
    return ReadFile(fs::path(UserDir(user)) / "system.yaml");
  }
  return LiveText();
}

auto SystemChanges::Candidate(const std::string& user) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  json out = {{"exists", false}, {"dirty", false}, {"stale", false},
              {"edits", json::array()}, {"edit_count", 0}};
  if (!HasCandidate(user)) return out;
  const auto dir = fs::path(UserDir(user));
  const auto live = LiveText();
  const auto text = ReadFile(dir / "system.yaml");
  auto edits = json::parse(ReadFile(dir / "edits.json"), nullptr, false);
  if (!edits.is_array()) edits = json::array();
  out["exists"] = true;
  out["dirty"] = text != live;
  out["stale"] = ReadFile(dir / "base.sha") != Sha256Hex(live);
  out["edit_count"] = edits.size();
  out["edits"] = std::move(edits);
  return out;
}

auto SystemChanges::Edit(const Who& who, const json& op)
    -> std::expected<SystemEdit, std::string> {
  if (!MayChange(who.role)) {
    return std::unexpected(
        std::string("your role may look and may not change anything"));
  }
  if (const auto why = Unwritable(); !why.empty()) {
    return std::unexpected(why);
  }
  // sshd's settings are an admin's, as `set ssh` is at the CLI: who may
  // sign in to the box is not a network change.
  if (const auto what = op.value("op", std::string());
      (what == "ssh" || what == "ssh_release") && who.role != "admin") {
    return std::unexpected(
        std::string("SSH's settings are an admin's to change"));
  }
  std::lock_guard<std::mutex> lk(mu_);
  const auto dir = fs::path(UserDir(who.user));
  const auto live = LiveText();
  const bool had = HasCandidate(who.user);
  const auto text = had ? ReadFile(dir / "system.yaml") : live;
  auto edit = EditSystem(text, op, deps_.mac_of);
  if (!edit) return std::unexpected(edit.error());
  if (edit->document == text) {
    return std::unexpected(std::string(
        "the configuration already says that: nothing to change"));
  }
  auto edits = had ? json::parse(ReadFile(dir / "edits.json"), nullptr, false)
                   : json::array();
  if (!edits.is_array()) edits = json::array();
  edits.push_back({{"what", edit->summary},
                   {"cli", edit->cli},
                   {"ifaces", edit->ifaces}});
  if (!WriteFile(dir / "system.yaml", edit->document) ||
      !WriteFile(dir / "edits.json", edits.dump()) ||
      (!had && !WriteFile(dir / "base.sha", Sha256Hex(live)))) {
    return std::unexpected(std::format(
        "the candidate could not be saved under {}", files_.state_dir));
  }
  return edit;
}

auto SystemChanges::Discard(const Who& who)
    -> std::expected<void, std::string> {
  if (!MayChange(who.role)) {
    return std::unexpected(
        std::string("your role may look and may not change anything"));
  }
  std::lock_guard<std::mutex> lk(mu_);
  std::error_code ec;
  fs::remove_all(UserDir(who.user), ec);
  return {};
}

auto SystemChanges::Review(const Who& who) const -> json {
  const auto cand = Candidate(who.user);
  const auto text = Text(who.user);
  const auto live = LiveText();
  json rows = json::array();
  int added = 0, removed = 0;
  for (const auto& r : DiffLines(live, text)) {
    if (r.kind == "add") ++added;
    if (r.kind == "del") ++removed;
    rows.push_back(
        {{"kind", r.kind}, {"a", r.a}, {"b", r.b}, {"text", r.text}});
  }
  MarkMoves(&rows);
  // As f-confd will judge it on this box, features and all.
  const auto here = deps_.features
                        ? std::optional(deps_.features())
                        : std::nullopt;
  const auto check = CheckSystem(text, here ? &*here : nullptr);
  std::set<std::string> ifaces;
  for (const auto& e : cand["edits"]) {
    for (const auto& i : e.value("ifaces", json::array())) {
      if (i.is_string()) ifaces.insert(i.get<std::string>());
    }
  }
  std::string why;
  const auto unwritable = Unwritable();
  if (!MayChange(who.role)) {
    why = "your role may look and may not change anything";
  } else if (!unwritable.empty()) {
    why = unwritable;
  } else if (!cand.value("dirty", false)) {
    why = "your candidate is the configuration as it runs: there is "
          "nothing to apply";
  } else if (cand.value("stale", false)) {
    why = "the configuration on the box changed after you started (the "
          "CLI, or somebody else's apply). Discard the candidate and make "
          "the change again on what runs now";
  } else if (!check.value("ok", false)) {
    why = std::format("the validator refuses it ({} problem(s))",
                      check.value("errors", 0));
  }
  return {{"candidate", cand},
          {"diff",
           {{"rows", std::move(rows)},
            {"added", added},
            {"removed", removed},
            {"same", added == 0 && removed == 0}}},
          {"check", check},
          {"can_apply", why.empty()},
          {"why_not", why},
          {"ifaces", ifaces}};
}

auto SystemChanges::StatusLocked() const -> json {
  json out = {{"up", false}, {"error", ""}, {"pending", false},
              {"seconds_remaining", 0}, {"commit", ""},
              {"rollback_to", ""}, {"commits", 0}};
  if (!deps_.confd) {
    out["error"] = "f-confd is not configured";
    return out;
  }
  const auto got = deps_.confd(Who{}, "show_status", {}, "", {});
  if (!got.reached || !got.ok) {
    out["error"] = got.error.empty() ? "f-confd is not answering"
                                     : got.error;
    return out;
  }
  const auto kv = ParseConfdReply(got.data);
  auto number = [&kv](const char* key) -> int64_t {
    const auto s = kv.value(key, std::string());
    if (s.empty() || s.find_first_not_of("0123456789") != std::string::npos ||
        s.size() > 12) {
      return 0;
    }
    return std::stoll(s);
  };
  out["up"] = true;
  out["pending"] = kv.value("confirm_pending", std::string()) == "yes";
  out["seconds_remaining"] = number("confirm_seconds_remaining");
  out["commit"] = kv.value("confirm_commit", std::string());
  out["rollback_to"] = kv.value("confirm_rollback_to", std::string());
  out["commits"] = number("commits");
  out["lock_holder"] = kv.value("lock_holder", std::string());
  // Whose the pending change is, as f-confd's commit records it (an
  // f-confd that does not say leaves it empty).
  out["author"] = kv.value("confirm_author", std::string());
  return out;
}

auto SystemChanges::Status() const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  return StatusLocked();
}

auto SystemChanges::LoadPending() const -> json {
  auto j = json::parse(
      ReadFile(fs::path(files_.state_dir) / "system" / "pending.json"),
      nullptr, false);
  return j.is_object() ? j : json(nullptr);
}

auto SystemChanges::Pending() const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  auto record = LoadPending();
  const auto status = StatusLocked();
  const auto now = deps_.now_s ? deps_.now_s() : 0;
  if (status.value("up", false)) {
    if (!status.value("pending", false)) return nullptr;
    if (!record.is_object()) {
      // Armed elsewhere: `einheit-f apply system confirmed`, by the
      // person f-confd's commit names (at the box's prompt, or in the
      // console's terminal), or by somebody it does not.
      const auto author = status.value("author", std::string());
      record = {{"foreign", true},
                {"user", author.empty() ? std::string("somebody")
                                        : author},
                {"from", "einheit-f"},
                {"summary",
                 "a system configuration applied with einheit-f apply "
                 "system confirmed"},
                {"commit", status.value("commit", "")}};
    }
    record["left_s"] = status.value("seconds_remaining", int64_t{0});
    record["confd_up"] = true;
    return record;
  }
  // The daemon is not answering: what was recorded still stands, and
  // the page says the countdown is the record's, not the daemon's.
  if (!record.is_object()) return nullptr;
  record["left_s"] =
      std::max<int64_t>(0, record.value("deadline_s", int64_t{0}) - now);
  record["confd_up"] = false;
  return record;
}

auto SystemChanges::End(const json& pending, const std::string& state,
                        const std::string& by, const std::string& note)
    -> void {
  std::error_code ec;
  const auto dir = fs::path(files_.state_dir) / "system";
  fs::remove(dir / "pending.json", ec);
  json last = pending.is_object() ? pending : json::object();
  last.erase("diff");
  last["state"] = state;
  last["ended_by"] = by;
  last["ended_s"] = deps_.now_s ? deps_.now_s() : 0;
  last["note"] = note;
  WriteFile(dir / "last.json", last.dump());
}

auto SystemChanges::Last() const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  auto j = json::parse(
      ReadFile(fs::path(files_.state_dir) / "system" / "last.json"), nullptr,
      false);
  return j.is_object() ? j : json(nullptr);
}

auto SystemChanges::Apply(const Who& who, int minutes,
                          const std::string& busy,
                          const sc::ChangeFacts& facts)
    -> std::expected<json, std::string> {
  if (!MayChange(who.role)) {
    return std::unexpected(
        std::string("your role may look and may not change anything"));
  }
  if (minutes < 1 || minutes > 1440) {
    return std::unexpected(
        std::string("the confirm window is 1 to 1440 minutes"));
  }
  if (const auto why = Unwritable(); !why.empty()) {
    return std::unexpected(why);
  }
  if (!busy.empty()) return std::unexpected(busy);
  std::lock_guard<std::mutex> lk(mu_);
  const auto status = StatusLocked();
  if (!status.value("up", false)) {
    return std::unexpected(std::format(
        "f-confd is not answering ({}). The countdown and the revert are "
        "its: without it a change that cuts you off would stay, so "
        "nothing is applied. Start it (systemctl start f-confd).",
        status.value("error", "")));
  }
  if (status.value("pending", false)) {
    return std::unexpected(std::string(
        "a system change is live and unconfirmed. Confirm it or revert "
        "it first"));
  }
  if (!HasCandidate(who.user)) {
    return std::unexpected(std::string("you have no candidate to apply"));
  }
  const auto dir = fs::path(UserDir(who.user));
  const auto live = LiveText();
  const auto text = ReadFile(dir / "system.yaml");
  if (text == live) {
    return std::unexpected(std::string(
        "your candidate is the configuration as it runs: nothing to "
        "apply"));
  }
  if (ReadFile(dir / "base.sha") != Sha256Hex(live)) {
    return std::unexpected(std::string(
        "the configuration on the box changed after you started. Discard "
        "the candidate and make the change again on what runs now"));
  }
  // As f-confd will judge it on this box, features and all.
  const auto here = deps_.features
                        ? std::optional(deps_.features())
                        : std::nullopt;
  const auto check = CheckSystem(text, here ? &*here : nullptr);
  if (!check.value("ok", false)) {
    std::string first;
    for (const auto& d : check["diagnostics"]) {
      if (d.value("severity", "") == "error") {
        first = d.value("message", "");
        break;
      }
    }
    return std::unexpected("the validator refuses it: " + first);
  }
  auto edits = json::parse(ReadFile(dir / "edits.json"), nullptr, false);
  if (!edits.is_array()) edits = json::array();

  // The candidate goes to f-confd as text. It checks it as it will
  // at the apply and keeps it under its digest; the commit then names
  // that digest, and f-confd writes the file. Nothing is written from
  // here, so a refusal at any step leaves nothing to take back but
  // the session.
  const auto staged = deps_.confd(who, kStageVerb, {text}, "", {});
  if (!staged.reached || !staged.ok) {
    return std::unexpected("f-confd did not take the configuration: " +
                           staged.error + ". Nothing was applied");
  }
  const auto digest =
      ParseConfdReply(staged.data).value("digest", std::string());
  if (digest.empty() || digest != sc::BodyDigest(text)) {
    return std::unexpected(std::string(
        "f-confd did not name the configuration it was handed. Nothing "
        "was applied"));
  }
  std::string session;
  auto undo = [&](const std::string& why) {
    if (!session.empty()) {
      (void)deps_.confd(who, "rollback", {"candidate"}, session, {});
    }
    return std::unexpected(why);
  };
  const auto opened = deps_.confd(who, "configure", {}, "", {});
  if (!opened.reached || !opened.ok) {
    return undo("f-confd did not open a candidate: " + opened.error +
                ". Nothing was applied");
  }
  session = opened.data;
  for (const auto& [key, value] :
       {std::pair<std::string, std::string>{kConfigKey, digest},
        std::pair<std::string, std::string>{kForceKey, "false"}}) {
    const auto set = deps_.confd(who, "set", {key, value}, session, {});
    if (!set.reached || !set.ok) {
      return undo("f-confd refused the candidate: " + set.error +
                  ". Nothing was applied");
    }
  }
  // What the change went through, for the box's change rules, and
  // what it was started from: f-confd refuses a candidate whose base
  // is no longer what runs.
  auto said = facts;
  said.document = "system";
  std::map<std::string, std::string> flags = {
      {"evidence", sc::FactsJson(said).dump()},
      {"base", sc::BodyDigest(live)}};
  if (!said.comment.empty()) flags["comment"] = said.comment;
  const auto committed = deps_.confd(
      who, "commit_confirmed", {std::to_string(minutes)}, session, flags);
  if (!committed.reached || !committed.ok) {
    return undo("f-confd refused the apply: " + committed.error +
                ". The configuration that was running still is");
  }
  session.clear();
  const auto reply = ParseConfdReply(committed.data);
  const auto now = deps_.now_s ? deps_.now_s() : 0;
  std::string summary;
  json ifaces = json::array();
  std::set<std::string> seen;
  for (const auto& e : edits) {
    summary += (summary.empty() ? "" : "; ") + e.value("what", "");
    for (const auto& i : e.value("ifaces", json::array())) {
      if (i.is_string() && seen.insert(i.get<std::string>()).second) {
        ifaces.push_back(i);
      }
    }
  }
  json rows = json::array();
  int added = 0, removed = 0;
  for (const auto& r : DiffLines(live, text)) {
    if (r.kind == "add") ++added;
    if (r.kind == "del") ++removed;
    rows.push_back(
        {{"kind", r.kind}, {"a", r.a}, {"b", r.b}, {"text", r.text}});
  }
  MarkMoves(&rows);
  json pending = {
      {"id", std::format("s{}", now)},
      {"user", who.user},
      {"role", who.role},
      {"from", who.from},
      {"summary", summary},
      {"edits", edits},
      {"ifaces", ifaces},
      {"diff",
       {{"rows", std::move(rows)}, {"added", added}, {"removed", removed},
        {"same", false}}},
      {"applied_s", now},
      {"window_s", minutes * 60},
      {"deadline_s", now + minutes * 60},
      {"commit", reply.value("commit_id", std::string())},
      {"before_sha", Sha256Hex(live)},
      {"after_sha", Sha256Hex(text)},
      // Both documents, so the change can be read by its parts (the
      // Changes area groups it) while it waits and after.
      {"before", live},
      {"after", text},
  };
  WriteFile(fs::path(files_.state_dir) / "system" / "pending.json",
            pending.dump());
  std::error_code ec;
  fs::remove_all(dir, ec);
  if (deps_.log) {
    deps_.log(std::format(
        "ui system change: applied by '{}' from {}, reverts in {} min "
        "unless confirmed: {}",
        who.user, who.from.empty() ? "?" : who.from, minutes, summary));
  }
  return pending;
}

auto SystemChanges::Confirm(const Who& who)
    -> std::expected<json, std::string> {
  if (!MayChange(who.role)) {
    return std::unexpected(
        std::string("your role may look and may not change anything"));
  }
  std::lock_guard<std::mutex> lk(mu_);
  const auto got = deps_.confd(who, "confirm", {}, "", {});
  if (!got.reached) {
    return std::unexpected("f-confd is not answering: " + got.error +
                           ". The change is not confirmed");
  }
  if (!got.ok) {
    return std::unexpected("f-confd did not confirm: " + got.error);
  }
  auto pending = LoadPending();
  if (!pending.is_object()) pending = json::object();
  End(pending, "confirmed", who.user, "");
  pending["state"] = "confirmed";
  return pending;
}

auto SystemChanges::Revert(const Who& who)
    -> std::expected<json, std::string> {
  if (!MayChange(who.role)) {
    return std::unexpected(
        std::string("your role may look and may not change anything"));
  }
  std::lock_guard<std::mutex> lk(mu_);
  const auto status = StatusLocked();
  if (!status.value("up", false)) {
    return std::unexpected(std::format(
        "f-confd is not answering ({}), so nothing was reverted from "
        "here. Its own timer still reverts the change when the window "
        "ends.",
        status.value("error", "")));
  }
  if (!status.value("pending", false)) {
    return std::unexpected(
        std::string("no system change is waiting to be confirmed"));
  }
  const auto got = deps_.confd(who, "rollback_previous", {}, "", {});
  if (!got.reached || !got.ok) {
    // The first revision f-confd ever recorded has nothing before it
    // in its history; only its own timer can take that one back.
    const auto left = status.value("seconds_remaining", int64_t{0});
    return std::unexpected(std::format(
        "f-confd could not revert now: {}. The window still runs: it "
        "puts the previous configuration back by itself in {}:{:02} "
        "unless the change is confirmed.",
        got.error, left / 60, left % 60));
  }
  auto pending = LoadPending();
  if (!pending.is_object()) pending = json::object();
  End(pending, "reverted", who.user, "");
  pending["state"] = "reverted";
  return pending;
}

auto SystemChanges::Tick() -> json {
  std::lock_guard<std::mutex> lk(mu_);
  const auto pending = LoadPending();
  if (!pending.is_object()) return nullptr;
  const auto status = StatusLocked();
  if (!status.value("up", false) || status.value("pending", false)) {
    return nullptr;
  }
  // The window is closed and nobody here closed it.
  const bool kept =
      Sha256Hex(LiveText()) == pending.value("after_sha", std::string());
  const auto summary = pending.value("summary", std::string());
  if (kept) {
    End(pending, "confirmed", "einheit-f",
        "confirmed outside the dashboard");
    return {{"action", "network confirmed"},
            {"summary", summary + " (confirmed with einheit-f)"},
            {"who", "einheit-f"}};
  }
  End(pending, "expired", "f-confd",
      "not confirmed in time: f-confd put the previous configuration "
      "back");
  return {{"action", "network expired"},
          {"summary", summary + " (not confirmed: reverted by f-confd)"},
          {"who", "f-confd"}};
}

}  // namespace einheit::adapters::fw
