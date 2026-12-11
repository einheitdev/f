/// @file changes_view.cc
/// @brief The Changes area's groups, words, ticks and checks. See
///     changes_view.h.

#include "adapters/fw/changes_view.h"

#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <format>
#include <fstream>
#include <optional>
#include <set>
#include <sstream>

#include "adapters/fw/policy_check.h"
#include "f/sysconfig/model.h"
#include "f/sysconfig/parse.h"

namespace einheit::adapters::fw {
namespace {

namespace fs = std::filesystem;
namespace sc = ::f::sysconfig;
using json = nlohmann::json;

auto SplitLines(std::string_view text) -> std::vector<std::string> {
  std::vector<std::string> out;
  size_t start = 0;
  while (start < text.size()) {
    auto end = text.find('\n', start);
    if (end == std::string_view::npos) end = text.size();
    std::string line(text.substr(start, end - start));
    if (!line.empty() && line.back() == '\r') line.pop_back();
    out.push_back(std::move(line));
    start = end + 1;
  }
  return out;
}

auto Trim(std::string_view s) -> std::string {
  const auto a = s.find_first_not_of(" \t");
  if (a == std::string_view::npos) return {};
  const auto b = s.find_last_not_of(" \t");
  return std::string(s.substr(a, b - a + 1));
}

auto Join(const std::vector<std::string>& v, std::string_view sep = ", ")
    -> std::string {
  std::string out;
  for (const auto& s : v) {
    if (!out.empty()) out += sep;
    out += s;
  }
  return out;
}

// A list as the summary writes it: "none" for an empty one.
auto ListOr(const std::vector<std::string>& v, std::string_view none)
    -> std::string {
  return v.empty() ? std::string(none) : Join(v);
}

auto Add(json* out, std::string subject, std::string text) -> void {
  out->push_back({{"kind", "add"},
                  {"subject", std::move(subject)},
                  {"before", ""},
                  {"after", ""},
                  {"text", std::move(text)}});
}

auto Del(json* out, std::string subject, std::string text) -> void {
  out->push_back({{"kind", "del"},
                  {"subject", std::move(subject)},
                  {"before", ""},
                  {"after", ""},
                  {"text", std::move(text)}});
}

auto Mod(json* out, std::string subject, std::string before,
         std::string after) -> void {
  if (before == after) return;
  out->push_back({{"kind", "mod"},
                  {"subject", std::move(subject)},
                  {"before", std::move(before)},
                  {"after", std::move(after)},
                  {"text", ""}});
}

// A lease time as a person writes one: 12h, 30m, 2d, 600s.
auto Dur(uint32_t s) -> std::string {
  if (s != 0 && s % 86400 == 0) return std::format("{}d", s / 86400);
  if (s != 0 && s % 3600 == 0) return std::format("{}h", s / 3600);
  if (s != 0 && s % 60 == 0) return std::format("{}m", s / 60);
  return std::format("{}s", s);
}

auto OnOff(bool v) -> std::string { return v ? "on" : "off"; }

// The key a YAML line starts with, or empty: `name:` and `name: v`, a
// quoted name too; not a flow mapping, a scalar or a URL's colon.
auto LineKey(std::string_view content) -> std::string {
  if (content.empty()) return {};
  if (content[0] == '{' || content[0] == '[' || content[0] == '#') {
    return {};
  }
  size_t colon = std::string_view::npos;
  if (content[0] == '"' || content[0] == '\'') {
    const auto close = content.find(content[0], 1);
    if (close == std::string_view::npos) return {};
    if (close + 1 < content.size() && content[close + 1] == ':') {
      return std::string(content.substr(1, close - 1));
    }
    return {};
  }
  for (size_t i = 0; i < content.size(); ++i) {
    const char c = content[i];
    if (c == ':' &&
        (i + 1 == content.size() || content[i + 1] == ' ' ||
         content[i + 1] == '\t')) {
      colon = i;
      break;
    }
    if (c == ' ' || c == '"' || c == '\'' || c == '#') return {};
  }
  if (colon == std::string_view::npos || colon == 0) return {};
  return std::string(content.substr(0, colon));
}

auto Key(std::string id, std::string section, std::string title,
         std::string icon) -> GroupKey {
  return {std::move(id), std::move(section), std::move(title),
          std::move(icon)};
}

// The model of one document, or nothing when it does not parse (a
// candidate with a mistake in it is still a change to show).
auto Model(std::string_view text) -> std::optional<sc::SystemConfig> {
  if (Trim(text).empty()) return sc::SystemConfig{};
  auto m = sc::ParseSystemConfigString(text);
  if (!m) return std::nullopt;
  return std::move(*m);
}

auto AddressOf(const sc::Interface& i) -> std::string {
  switch (i.mode) {
    case sc::AddressMode::kStatic:
      return i.address;
    case sc::AddressMode::kDhcpClient:
      return "dhcp";
    case sc::AddressMode::kUnconfigured:
      break;
  }
  return "none";
}

auto RangesOf(const sc::DhcpServer& d) -> std::string {
  std::vector<std::string> out;
  for (const auto& r : d.Ranges()) out.push_back(r.Written());
  return ListOr(out, "none");
}

// ---- the words for each part of system.yaml -------------------------

auto SumInterfaces(const sc::SystemConfig& a, const sc::SystemConfig& b,
                   json* out) -> void {
  if (a.addressing != b.addressing) {
    auto word = [](sc::Addressing x) {
      return x == sc::Addressing::kExternal ? std::string("external")
                                            : std::string("f");
    };
    Mod(out, "addressing", word(a.addressing), word(b.addressing));
  }
  for (const auto& z : b.zones) {
    if (a.FindZone(z.name) == nullptr) Add(out, "zone", z.name);
  }
  for (const auto& z : a.zones) {
    if (b.FindZone(z.name) == nullptr) Del(out, "zone", z.name);
  }
  for (const auto& i : b.interfaces) {
    const auto* was = a.FindInterface(i.name);
    if (was == nullptr) {
      std::vector<std::string> parts;
      if (i.vlan != 0) {
        parts.push_back(std::format("VLAN {} on {}", i.vlan, i.parent));
      }
      parts.push_back(AddressOf(i));
      if (!i.address6.empty()) parts.push_back(i.address6);
      if (!i.zone.empty()) parts.push_back(i.zone);
      Add(out, i.name, Join(parts, " · "));
      continue;
    }
    const auto s = i.name + ":";
    Mod(out, s + " address", AddressOf(*was), AddressOf(i));
    Mod(out, s + " IPv6 address", was->address6.empty() ? "none"
                                                       : was->address6,
        i.address6.empty() ? "none" : i.address6);
    Mod(out, s + " service zone", was->zone.empty() ? "none" : was->zone,
        i.zone.empty() ? "none" : i.zone);
    Mod(out, s + " hardware", was->match.value, i.match.value);
    if (was->vlan != i.vlan) {
      Mod(out, s + " VLAN", std::to_string(was->vlan),
          std::to_string(i.vlan));
    }
    Mod(out, s + " parent", was->parent, i.parent);
  }
  for (const auto& i : a.interfaces) {
    if (b.FindInterface(i.name) == nullptr) Del(out, i.name, "");
  }
}

auto RouteWords(const sc::Route& r) -> std::string {
  std::string out = "via " + r.via;
  if (!r.interface.empty()) out += " · " + r.interface;
  if (r.metric != 0) out += std::format(" · metric {}", r.metric);
  return out;
}

auto SumRoutes(const sc::SystemConfig& a, const sc::SystemConfig& b,
               json* out) -> void {
  auto find = [](const sc::SystemConfig& c, const std::string& to)
      -> const sc::Route* {
    for (const auto& r : c.routes) {
      if (r.to == to) return &r;
    }
    return nullptr;
  };
  for (const auto& r : b.routes) {
    const auto* was = find(a, r.to);
    if (was == nullptr) {
      Add(out, r.to, RouteWords(r));
    } else {
      Mod(out, r.to + ":", RouteWords(*was), RouteWords(r));
    }
  }
  for (const auto& r : a.routes) {
    if (find(b, r.to) == nullptr) Del(out, r.to, "");
  }
  // A static port's default gateway is a route too.
  for (const auto& i : b.interfaces) {
    const auto* was = a.FindInterface(i.name);
    const auto before = was == nullptr ? std::string() : was->gateway;
    if (before == i.gateway) continue;
    if (before.empty()) {
      Add(out, i.name + ": gateway", i.gateway);
    } else if (i.gateway.empty()) {
      Del(out, i.name + ": gateway", before);
    } else {
      Mod(out, i.name + ": gateway", before, i.gateway);
    }
  }
  for (const auto& i : a.interfaces) {
    if (b.FindInterface(i.name) == nullptr && !i.gateway.empty()) {
      Del(out, i.name + ": gateway", i.gateway);
    }
  }
}

auto DhcpWords(const sc::DhcpServer& d) -> std::string {
  std::vector<std::string> parts = {RangesOf(d),
                                    "lease " + Dur(d.lease_seconds)};
  if (d.static_only) parts.push_back("reserved devices only");
  if (!d.gateway.empty()) parts.push_back("gateway " + d.gateway);
  if (!d.dns_servers.empty()) {
    parts.push_back("DNS " + Join(d.dns_servers));
  }
  if (!d.ntp_servers.empty()) {
    parts.push_back("NTP " + Join(d.ntp_servers));
  }
  if (!d.domain.empty()) parts.push_back("domain " + d.domain);
  if (!d.options.empty()) {
    parts.push_back(std::format("{} option{}", d.options.size(),
                                d.options.size() == 1 ? "" : "s"));
  }
  return Join(parts, " · ");
}

auto SumDhcp(const sc::SystemConfig& a, const sc::SystemConfig& b,
             json* out) -> void {
  for (const auto& d : b.dhcp) {
    const auto& zone = d.bind.zone;
    const auto* was = a.FindDhcp(zone);
    const auto s = zone + ":";
    if (was == nullptr) {
      Add(out, s, DhcpWords(d));
      for (const auto& r : d.reservations) {
        Add(out, s, std::format("{}{} → {}",
                                r.hostname.empty() ? "" : r.hostname + " ",
                                r.mac, r.address));
      }
      continue;
    }
    Mod(out, s + " range", RangesOf(*was), RangesOf(d));
    Mod(out, s + " lease", Dur(was->lease_seconds), Dur(d.lease_seconds));
    Mod(out, s + " reserved devices only", OnOff(was->static_only),
        OnOff(d.static_only));
    Mod(out, s + " gateway",
        was->gateway.empty() ? "this box" : was->gateway,
        d.gateway.empty() ? "this box" : d.gateway);
    Mod(out, s + " DNS servers", ListOr(was->dns_servers, "default"),
        ListOr(d.dns_servers, "default"));
    Mod(out, s + " NTP servers", ListOr(was->ntp_servers, "default"),
        ListOr(d.ntp_servers, "default"));
    Mod(out, s + " domain", was->domain.empty() ? "none" : was->domain,
        d.domain.empty() ? "none" : d.domain);
    Mod(out, s + " search", ListOr(was->search, "none"),
        ListOr(d.search, "none"));
    // Options by number.
    for (const auto& o : d.options) {
      const sc::DhcpOption* old = nullptr;
      for (const auto& p : was->options) {
        if (p.code == o.code) old = &p;
      }
      if (old == nullptr) {
        Add(out, s, std::format("option {} {}", o.code, o.value));
      } else {
        Mod(out, std::format("{} option {}", s, o.code), old->value,
            o.value);
      }
    }
    for (const auto& p : was->options) {
      const bool kept = std::any_of(
          d.options.begin(), d.options.end(),
          [&p](const sc::DhcpOption& o) { return o.code == p.code; });
      if (!kept) Del(out, s, std::format("option {}", p.code));
    }
    // Reservations by MAC.
    for (const auto& r : d.reservations) {
      const sc::Reservation* old = nullptr;
      for (const auto& q : was->reservations) {
        if (q.mac == r.mac) old = &q;
      }
      if (old == nullptr) {
        Add(out, s, std::format("{}{} → {}",
                                r.hostname.empty() ? "" : r.hostname + " ",
                                r.mac, r.address));
        continue;
      }
      Mod(out, std::format("{} {} address", s, r.mac), old->address,
          r.address);
      Mod(out, std::format("{} {} name", s, r.mac),
          old->hostname.empty() ? "none" : old->hostname,
          r.hostname.empty() ? "none" : r.hostname);
    }
    for (const auto& q : was->reservations) {
      const bool kept = std::any_of(
          d.reservations.begin(), d.reservations.end(),
          [&q](const sc::Reservation& r) { return r.mac == q.mac; });
      if (!kept) {
        Del(out, s, std::format("reservation {}{}", q.mac,
                                q.hostname.empty() ? ""
                                                   : " (" + q.hostname +
                                                         ")"));
      }
    }
  }
  for (const auto& d : a.dhcp) {
    if (b.FindDhcp(d.bind.zone) == nullptr) {
      Del(out, d.bind.zone + ":", "no DHCP server");
    }
  }
}

auto SumDns(const sc::SystemConfig& a, const sc::SystemConfig& b,
            json* out) -> void {
  auto find = [](const sc::SystemConfig& c, const std::string& zone)
      -> const sc::DnsForwarder* {
    for (const auto& f : c.dns) {
      if (f.bind.zone == zone) return &f;
    }
    return nullptr;
  };
  for (const auto& f : b.dns) {
    const auto s = f.bind.zone + ":";
    const auto* was = find(a, f.bind.zone);
    if (was == nullptr) {
      Add(out, s, "upstream " + ListOr(f.upstreams, "the system resolver"));
      continue;
    }
    Mod(out, s + " upstream", ListOr(was->upstreams, "the system resolver"),
        ListOr(f.upstreams, "the system resolver"));
    Mod(out, s + " rebind protection", OnOff(was->stop_dns_rebind),
        OnOff(f.stop_dns_rebind));
  }
  for (const auto& f : a.dns) {
    if (find(b, f.bind.zone) == nullptr) {
      Del(out, f.bind.zone + ":", "no DNS forwarder");
    }
  }
  // Host records: a name has at most one IPv4 and one IPv6 address.
  auto family = [](const std::string& addr) {
    return addr.find(':') != std::string::npos ? 6 : 4;
  };
  auto record = [&family](const sc::SystemConfig& c, const std::string& n,
                          int fam) -> const sc::DnsHost* {
    for (const auto& h : c.dns_hosts) {
      if (h.name == n && family(h.address) == fam) return &h;
    }
    return nullptr;
  };
  for (const auto& h : b.dns_hosts) {
    const auto* was = record(a, h.name, family(h.address));
    if (was == nullptr) {
      Add(out, h.name, "→ " + h.address);
    } else {
      Mod(out, h.name + ":", was->address, h.address);
    }
  }
  for (const auto& h : a.dns_hosts) {
    if (record(b, h.name, family(h.address)) == nullptr) {
      Del(out, h.name, h.address);
    }
  }
}

auto SumNtp(const sc::SystemConfig& a, const sc::SystemConfig& b,
            json* out) -> void {
  auto find = [](const sc::SystemConfig& c, const std::string& zone)
      -> const sc::NtpService* {
    for (const auto& n : c.ntp) {
      if (n.bind.zone == zone) return &n;
    }
    return nullptr;
  };
  for (const auto& n : b.ntp) {
    const auto& zone = n.bind.zone;
    const auto* was = find(a, zone);
    if (was == nullptr) {
      if (n.serve) {
        Add(out, "serve", zone +
                              (n.upstreams.empty()
                                   ? std::string()
                                   : " · upstream " + Join(n.upstreams)));
      } else {
        Add(out, zone + ":", "upstream " + ListOr(n.upstreams, "none"));
      }
      continue;
    }
    Mod(out, zone + ": upstream", ListOr(was->upstreams, "none"),
        ListOr(n.upstreams, "none"));
    Mod(out, zone + ": serve", OnOff(was->serve), OnOff(n.serve));
  }
  for (const auto& n : a.ntp) {
    if (find(b, n.bind.zone) == nullptr) {
      Del(out, n.bind.zone + ":", "no time service");
    }
  }
}

auto SumSsh(const sc::SystemConfig& a, const sc::SystemConfig& b,
            json* out) -> void {
  const auto& x = a.ssh;
  const auto& y = b.ssh;
  if (x.stated != y.stated) {
    if (y.stated) {
      Add(out, "SSH", "run by f");
    } else {
      Del(out, "SSH", "given back to the system");
    }
  }
  Mod(out, "SSH", OnOff(x.enabled), OnOff(y.enabled));
  if (x.port != y.port) {
    Mod(out, "port", std::to_string(x.port), std::to_string(y.port));
  }
  auto pw = [](const std::optional<bool>& p) {
    return p.has_value() ? OnOff(*p) : std::string("automatic");
  };
  Mod(out, "password login", pw(x.password), pw(y.password));
  Mod(out, "root login", x.root_login, y.root_login);
}

auto LogWords(const sc::LogTarget& t) -> std::string {
  return std::format("{}:{} · {}", t.host, t.port, t.protocol);
}

auto SumLogging(const sc::SystemConfig& a, const sc::SystemConfig& b,
                json* out) -> void {
  auto find = [](const sc::SystemConfig& c, const std::string& host)
      -> const sc::LogTarget* {
    for (const auto& t : c.log_targets) {
      if (t.host == host) return &t;
    }
    return nullptr;
  };
  for (const auto& t : b.log_targets) {
    const auto* was = find(a, t.host);
    if (was == nullptr) {
      Add(out, "", LogWords(t));
      continue;
    }
    if (was->port != t.port) {
      Mod(out, t.host + ": port", std::to_string(was->port),
          std::to_string(t.port));
    }
    Mod(out, t.host + ": protocol", was->protocol, t.protocol);
  }
  for (const auto& t : a.log_targets) {
    if (find(b, t.host) == nullptr) Del(out, "", LogWords(t));
  }
}

auto SumBox(const sc::SystemConfig& a, const sc::SystemConfig& b,
            std::string_view which, json* out) -> void {
  auto one = [out](const char* what, const std::string& x,
                   const std::string& y) {
    if (x == y) return;
    if (x.empty()) {
      Add(out, what, y);
    } else if (y.empty()) {
      Del(out, what, x + " (left to the image)");
    } else {
      Mod(out, what, x, y);
    }
  };
  if (which == "hostname") one("host name", a.hostname, b.hostname);
  if (which == "timezone") one("time zone", a.timezone, b.timezone);
  // Not the image's when it is taken away: `edit` then has none.
  if (which == "editor" && a.editor != b.editor) {
    if (a.editor.empty()) {
      Add(out, "editor", b.editor);
    } else if (b.editor.empty()) {
      Del(out, "editor", a.editor + " (none configured)");
    } else {
      Mod(out, "editor", a.editor, b.editor);
    }
  }
}

// ---- a YAML text the model does not know, key by key ------------------

auto Scalar(const YAML::Node& n) -> std::string {
  if (n.IsScalar()) return n.Scalar();
  if (n.IsNull()) return "";
  if (n.IsSequence()) {
    std::vector<std::string> items;
    for (const auto& i : n) {
      if (!i.IsScalar()) return "";
      items.push_back(i.Scalar());
    }
    return Join(items);
  }
  return "";
}

auto Flatten(const YAML::Node& n, const std::string& prefix,
             std::map<std::string, std::string>* out) -> void {
  if (n.IsMap()) {
    for (const auto& kv : n) {
      const auto k = kv.first.as<std::string>("");
      Flatten(kv.second, prefix.empty() ? k : prefix + " " + k, out);
    }
    return;
  }
  if (n.IsSequence()) {
    const auto s = Scalar(n);
    bool scalars = true;
    for (const auto& i : n) scalars = scalars && i.IsScalar();
    if (scalars) {
      (*out)[prefix] = s;
      return;
    }
    int idx = 0;
    for (const auto& i : n) {
      // An item is named by its first scalar, as a person would.
      std::string name = std::to_string(++idx);
      if (i.IsMap()) {
        for (const auto& kv : i) {
          if (kv.second.IsScalar()) {
            name = kv.second.Scalar();
            break;
          }
        }
      }
      Flatten(i, prefix.empty() ? name : prefix + " " + name, out);
    }
    return;
  }
  (*out)[prefix] = Scalar(n);
}

auto Leaves(std::string_view text, const std::vector<std::string>& under)
    -> std::map<std::string, std::string> {
  std::map<std::string, std::string> out;
  YAML::Node n;
  try {
    n = YAML::Load(std::string(text));
  } catch (const YAML::Exception&) {
    return out;
  }
  for (const auto& k : under) {
    if (!n.IsMap()) return out;
    n = n[k];
    if (!n) return out;
  }
  try {
    Flatten(n, "", &out);
  } catch (const YAML::Exception&) {
    out.clear();
  }
  return out;
}

auto IsComment(std::string_view t) -> bool {
  const auto s = Trim(t);
  return s.empty() || s[0] == '#';
}

}  // namespace

// ---- groups --------------------------------------------------------------

auto GroupSlug(std::string_view prefix, std::string_view name)
    -> std::string {
  std::string out(prefix);
  out += '-';
  bool dash = true;
  for (const char c : name) {
    const auto u = static_cast<unsigned char>(c);
    if (std::isalnum(u)) {
      out.push_back(static_cast<char>(std::tolower(u)));
      dash = false;
    } else if (!dash) {
      out.push_back('-');
      dash = true;
    }
  }
  while (!out.empty() && out.back() == '-') out.pop_back();
  return out;
}

auto YamlKeyPaths(std::string_view text)
    -> std::vector<std::vector<std::string>> {
  const auto lines = SplitLines(text);
  std::vector<std::vector<std::string>> out(lines.size());
  std::vector<std::pair<int, std::string>> stack;
  std::vector<size_t> waiting;
  bool any = false;
  for (size_t i = 0; i < lines.size(); ++i) {
    const auto& line = lines[i];
    const auto first = line.find_first_not_of(' ');
    if (first == std::string::npos || line[first] == '#') {
      waiting.push_back(i);
      continue;
    }
    int indent = static_cast<int>(first);
    std::string_view content = std::string_view(line).substr(first);
    while (content.size() >= 2 && content[0] == '-' && content[1] == ' ') {
      content.remove_prefix(2);
      indent += 2;
      while (!content.empty() && content[0] == ' ') {
        content.remove_prefix(1);
        ++indent;
      }
    }
    const auto key = LineKey(content);
    if (!key.empty()) {
      while (!stack.empty() && stack.back().first >= indent) {
        stack.pop_back();
      }
      stack.emplace_back(indent, key);
    } else {
      // A value that goes on (a flow mapping, a list item's scalar): it
      // is inside what the lines above it opened.
      while (!stack.empty() && stack.back().first >= indent) {
        stack.pop_back();
      }
    }
    std::vector<std::string> path;
    for (const auto& [_, k] : stack) path.push_back(k);
    for (const auto w : waiting) out[w] = path;
    waiting.clear();
    out[i] = std::move(path);
    any = true;
  }
  // Comments and blank lines at the end: the last path there was.
  if (any) {
    for (const auto w : waiting) {
      out[w] = w > 0 ? out[w - 1] : std::vector<std::string>{};
    }
  }
  return out;
}

auto YamlGroupOf(const std::vector<std::string>& path,
                 std::string_view file) -> GroupKey {
  if (file == "change-rules.yaml") {
    return Key("set-rules", "settings", "Change rules", "policy");
  }
  if (file == "fd.yaml") {
    return Key("set-fd", "settings", "Daemon settings", "system");
  }
  if (file == "features.yaml") {
    return Key("set-features", "settings", "Features", "system");
  }
  if (file == "history.yaml") {
    return Key("set-history", "settings", "History remote", "changes");
  }
  if (file != "system.yaml") {
    return Key(GroupSlug("set", file), "settings", std::string(file),
               "file");
  }
  if (path.empty()) return {};
  const auto& top = path[0];
  if (top == "hostname") {
    return Key("sys-hostname", "settings", "Host name", "system");
  }
  if (top == "timezone") {
    return Key("sys-timezone", "settings", "Time zone", "clock");
  }
  if (top == "editor") {
    return Key("sys-editor", "settings", "Editor", "file");
  }
  if (top == "interfaces" && path.size() >= 3 && path[2] == "gateway") {
    return Key("sys-routes", "network", "Routes", "network");
  }
  if (top == "addressing" || top == "zones" || top == "interfaces") {
    return Key("sys-interfaces", "network", "Interfaces", "network");
  }
  if (top == "routes") {
    return Key("sys-routes", "network", "Routes", "network");
  }
  if (top == "services") {
    if (path.size() < 2) return {};
    const auto& sub = path[1];
    if (sub == "dhcp") {
      return Key("sys-dhcp", "services", "DHCP", "service");
    }
    if (sub == "dns" || sub == "dns_hosts") {
      return Key("sys-dns", "services", "DNS", "service");
    }
    if (sub == "ntp") return Key("sys-ntp", "services", "NTP", "clock");
    return Key(GroupSlug("sys", sub), "services", sub, "service");
  }
  if (top == "logging") {
    return Key("sys-logging", "services", "Logging", "list");
  }
  if (top == "ssh") return Key("sys-ssh", "services", "SSH", "lock");
  if (top == "metrics") {
    return Key("sys-metrics", "services", "Metrics", "chart");
  }
  if (top == "backups" || top == "backup") {
    return Key("sys-backups", "settings", "Backups", "upload");
  }
  if (top == "history") {
    return Key("sys-history", "settings", "History remote", "changes");
  }
  if (top == "change_rules" || top == "change-rules") {
    return Key("sys-rules", "settings", "Change rules", "policy");
  }
  return Key(GroupSlug("sys", top), "settings", top, "system");
}

namespace {

// The rows of `diff` (all of it, as DiffLines gives with a context that
// covers the whole text) that are group `id`'s: its changes and three
// lines around each, with a gap where rows are left out.
auto RowsOf(const std::vector<DiffRow>& all,
            const std::vector<std::string>& owner, const std::string& id)
    -> json {
  std::vector<bool> keep(all.size(), false);
  for (size_t i = 0; i < all.size(); ++i) {
    if (owner[i] != id) continue;
    keep[i] = true;
    for (size_t k = 1; k <= 3; ++k) {
      if (i >= k && all[i - k].kind == "ctx") keep[i - k] = true;
      if (i + k < all.size() && all[i + k].kind == "ctx") keep[i + k] = true;
    }
  }
  // Context stops at another group's change.
  json rows = json::array();
  bool gap = false;
  bool started = false;
  for (size_t i = 0; i < all.size(); ++i) {
    if (!keep[i]) {
      gap = started;
      continue;
    }
    if (gap) rows.push_back({{"kind", "gap"}, {"a", 0}, {"b", 0},
                             {"text", ""}});
    gap = false;
    started = true;
    rows.push_back({{"kind", all[i].kind},
                    {"a", all[i].a},
                    {"b", all[i].b},
                    {"text", all[i].text}});
  }
  return rows;
}

auto Counts(const json& rows) -> std::pair<int, int> {
  int added = 0, removed = 0;
  for (const auto& r : rows) {
    if (r.value("kind", "") == "add") ++added;
    if (r.value("kind", "") == "del") ++removed;
  }
  return {added, removed};
}

auto Digest(const std::string& id, const json& rows) -> std::string {
  std::string text = id;
  for (const auto& r : rows) {
    const auto k = r.value("kind", "");
    if (k == "ctx" || k == "gap") continue;
    text += '\n' + k + ' ' + r.value("text", std::string());
  }
  return Sha256Hex(text).substr(0, 16);
}

auto NewGroup(const GroupKey& key, std::string path, std::string lang,
              json rows) -> json {
  const auto [added, removed] = Counts(rows);
  return {{"id", key.id},
          {"section", key.section},
          {"title", key.title},
          {"icon", key.icon},
          {"path", std::move(path)},
          {"lang", std::move(lang)},
          {"state", "changed"},
          {"added", added},
          {"removed", removed},
          {"digest", Digest(key.id, rows)},
          {"rows", std::move(rows)},
          {"summary", json::array()},
          {"notes", json::array()},
          {"flags", json::array()}};
}

// Which group every changed line of a YAML file is: the diff with all
// of its context, the group of each row (empty for an unchanged one),
// and the groups in the order the file has them.
struct Owners {
  std::vector<DiffRow> all;
  std::vector<std::string> owner;
  std::map<std::string, GroupKey> keys;
  std::vector<std::string> order;
  std::vector<std::vector<std::string>> live_paths;
  std::vector<std::vector<std::string>> cand_paths;
};

auto OwnersOf(std::string_view file, std::string_view live,
              std::string_view cand) -> Owners {
  Owners o;
  o.all = DiffLines(live, cand, 1 << 20);
  o.live_paths = YamlKeyPaths(live);
  o.cand_paths = YamlKeyPaths(cand);
  auto& all = o.all;
  auto& owner = o.owner;
  auto& keys = o.keys;
  auto& order = o.order;
  owner.assign(all.size(), std::string());
  for (size_t i = 0; i < all.size(); ++i) {
    const auto& r = all[i];
    if (r.kind != "add" && r.kind != "del") continue;
    const auto& paths = r.kind == "add" ? o.cand_paths : o.live_paths;
    const int line = r.kind == "add" ? r.b : r.a;
    const auto path = line >= 1 && line <= static_cast<int>(paths.size())
                          ? paths[line - 1]
                          : std::vector<std::string>{};
    auto key = YamlGroupOf(path, file);
    owner[i] = key.id;
    if (key.id.empty()) continue;
    if (!keys.contains(key.id)) order.push_back(key.id);
    keys[key.id] = key;
  }
  // A line that opens a section (`services:`) belongs with what it
  // opens: the next change that has a group, else the last one.
  for (size_t i = 0; i < all.size(); ++i) {
    if (owner[i].empty() && (all[i].kind == "add" || all[i].kind == "del")) {
      for (size_t k = i + 1; k < all.size(); ++k) {
        if (!owner[k].empty()) {
          owner[i] = owner[k];
          break;
        }
      }
      for (size_t k = i; owner[i].empty() && k > 0; --k) {
        if (!owner[k - 1].empty()) owner[i] = owner[k - 1];
      }
      if (owner[i].empty()) {
        auto key = YamlGroupOf({"?"}, file);
        owner[i] = key.id;
        if (!keys.contains(key.id)) order.push_back(key.id);
        keys[key.id] = key;
      }
    }
  }
  return o;
}

// The groups of one YAML file of /etc/f.
auto YamlGroups(std::string_view file, std::string_view path_word,
                std::string_view live, std::string_view cand)
    -> std::vector<json> {
  std::vector<json> out;
  if (live == cand) return out;
  auto o = OwnersOf(file, live, cand);
  const auto& all = o.all;
  const auto& owner = o.owner;
  auto& keys = o.keys;
  const auto& order = o.order;
  const auto& live_paths = o.live_paths;
  const auto& cand_paths = o.cand_paths;
  for (const auto& id : order) {
    const auto& key = keys[id];
    auto rows = RowsOf(all, owner, id);
    std::string path = std::string(path_word);
    auto g = NewGroup(key, path, "yaml", std::move(rows));
    // The keys the group is about, for the path the header shows.
    std::set<std::string> tops;
    for (size_t i = 0; i < all.size(); ++i) {
      if (owner[i] != id) continue;
      const auto& paths = all[i].kind == "add" ? cand_paths : live_paths;
      const int line = all[i].kind == "add" ? all[i].b : all[i].a;
      if (line < 1 || line > static_cast<int>(paths.size())) continue;
      const auto& p = paths[line - 1];
      if (p.empty()) continue;
      tops.insert(p[0] == "services" && p.size() > 1 ? "services." + p[1]
                                                     : p[0]);
    }
    if (!tops.empty()) {
      g["path"] = std::string(path_word) + " › " +
                  Join(std::vector<std::string>(tops.begin(), tops.end()));
    }
    g["summary"] = file == "system.yaml"
                       ? SummariseSystem(live, cand, id)
                       : SummariseYaml(live, cand);
    if (g["summary"].empty()) g["summary"] = SummariseLines(g["rows"]);
    out.push_back(std::move(g));
  }
  return out;
}

}  // namespace

auto RevertYamlGroup(std::string_view live, std::string_view candidate,
                     const std::string& id, std::string_view file)
    -> std::string {
  const auto o = OwnersOf(file, live, candidate);
  const auto live_lines = SplitLines(live);
  std::string out;
  for (size_t i = 0; i < o.all.size(); ++i) {
    const auto& r = o.all[i];
    const bool mine = o.owner[i] == id;
    if (r.kind == "ctx" || (r.kind == "add" && !mine)) {
      out += r.text + "\n";
    } else if (r.kind == "del" && mine) {
      out += (r.a >= 1 && r.a <= static_cast<int>(live_lines.size())
                  ? live_lines[r.a - 1]
                  : r.text) +
             "\n";
    }
  }
  return out;
}

auto ChangeGroups(const ChangesInput& in) -> json {
  json out = json::array();
  const fs::path source(in.policy_source);
  const auto root = in.policy_directory ? source : source.parent_path();
  for (const auto& f : in.policy_files) {
    if (f.value("state", "") == "same") continue;
    const auto name = f.value("name", std::string());
    auto stem = name;
    if (stem.ends_with(".fw")) stem.resize(stem.size() - 3);
    GroupKey key = Key(GroupSlug("fw", stem), "policy", name, "file");
    const auto path = in.policy_directory ? (source / name).string()
                                          : in.policy_source;
    auto rows = f.contains("diff") ? f["diff"].value("rows", json::array())
                                   : json::array();
    auto g = NewGroup(key, path, "fwl", std::move(rows));
    g["state"] = f.value("state", "changed");
    g["summary"] = SummariseLines(g["rows"]);
    out.push_back(std::move(g));
  }
  for (const auto& f : in.test_files) {
    if (f.value("state", "") == "same") continue;
    const auto name = f.value("name", std::string());
    auto stem = name;
    if (stem.ends_with(".pkt")) stem.resize(stem.size() - 4);
    GroupKey key = Key(GroupSlug("pkt", stem), "policy", "tests/" + name,
                       "play");
    auto rows = f.contains("diff") ? f["diff"].value("rows", json::array())
                                   : json::array();
    auto g = NewGroup(key, (root / "tests" / name).string(), "pkt",
                      std::move(rows));
    g["state"] = f.value("state", "changed");
    g["summary"] = SummariseLines(g["rows"]);
    out.push_back(std::move(g));
  }
  std::vector<json> yaml = YamlGroups("system.yaml", "system.yaml",
                                      in.system_live, in.system_candidate);
  for (const auto& [name, texts] : in.other_files) {
    auto more = YamlGroups(name, name, texts.first, texts.second);
    yaml.insert(yaml.end(), more.begin(), more.end());
  }
  // Network, then services, then the box's settings; within a section,
  // in the order the document has them.
  for (const char* section : {"network", "services", "settings"}) {
    for (auto& g : yaml) {
      if (g.is_object() && g.value("section", "") == section) {
        out.push_back(std::move(g));
      }
    }
  }
  return out;
}

auto ChangeSections(const json& groups) -> json {
  static const std::vector<std::array<const char*, 3>> kSections = {
      {"policy", "Policy", "policy"},
      {"network", "Network", "network"},
      {"services", "Services", "service"},
      {"settings", "Settings", "system"}};
  json out = json::array();
  for (const auto& [key, label, icon] : kSections) {
    json s = {{"key", key}, {"label", label}, {"icon", icon},
              {"added", 0}, {"removed", 0}, {"groups", json::array()}};
    for (const auto& g : groups) {
      if (g.value("section", "") != key) continue;
      s["added"] = s["added"].get<int>() + g.value("added", 0);
      s["removed"] = s["removed"].get<int>() + g.value("removed", 0);
      s["groups"].push_back(g);
    }
    if (!s["groups"].empty()) out.push_back(std::move(s));
  }
  return out;
}

// ---- in words ------------------------------------------------------------

auto SummariseSystem(std::string_view live, std::string_view candidate,
                     std::string_view group_id) -> json {
  json out = json::array();
  const auto a = Model(live);
  const auto b = Model(candidate);
  const std::string id(group_id);
  // A document the model cannot read (a section a later f adds, a
  // mistake in the candidate) is still said, key by key.
  if (a && b) {
    if (id == "sys-interfaces") SumInterfaces(*a, *b, &out);
    if (id == "sys-routes") SumRoutes(*a, *b, &out);
    if (id == "sys-dhcp") SumDhcp(*a, *b, &out);
    if (id == "sys-dns") SumDns(*a, *b, &out);
    if (id == "sys-ntp") SumNtp(*a, *b, &out);
    if (id == "sys-ssh") SumSsh(*a, *b, &out);
    if (id == "sys-logging") SumLogging(*a, *b, &out);
    if (id == "sys-hostname") SumBox(*a, *b, "hostname", &out);
    if (id == "sys-timezone") SumBox(*a, *b, "timezone", &out);
    if (id == "sys-editor") SumBox(*a, *b, "editor", &out);
  }
  if (out.empty()) {
    // What the model has no words for: the section key by key.
    static const std::map<std::string, std::vector<std::string>> kUnder = {
        {"sys-metrics", {"metrics"}},
        {"sys-backups", {"backups"}},
        {"sys-history", {"history"}},
        {"sys-rules", {"change_rules"}},
        {"sys-interfaces", {"interfaces"}},
        {"sys-routes", {"routes"}},
        {"sys-dhcp", {"services", "dhcp"}},
        {"sys-dns", {"services", "dns"}},
        {"sys-ntp", {"services", "ntp"}},
        {"sys-ssh", {"ssh"}},
        {"sys-logging", {"logging"}},
        {"sys-hostname", {"hostname"}},
        {"sys-timezone", {"timezone"}},
        {"sys-editor", {"editor"}}};
    std::vector<std::string> under;
    if (const auto it = kUnder.find(id); it != kUnder.end()) {
      under = it->second;
    } else if (id.starts_with("sys-")) {
      under = {id.substr(4)};
    }
    if (!under.empty()) out = SummariseYaml(live, candidate, under);
  }
  return out;
}

auto SummariseYaml(std::string_view live, std::string_view candidate,
                   const std::vector<std::string>& under) -> json {
  json out = json::array();
  const auto a = Leaves(live, under);
  const auto b = Leaves(candidate, under);
  auto label = [](const std::string& k) {
    std::string s = k;
    std::replace(s.begin(), s.end(), '_', ' ');
    return s;
  };
  for (const auto& [k, v] : b) {
    const auto it = a.find(k);
    if (it == a.end()) {
      Add(&out, label(k), v);
    } else {
      Mod(&out, label(k), it->second.empty() ? "none" : it->second,
          v.empty() ? "none" : v);
    }
  }
  for (const auto& [k, v] : a) {
    if (!b.contains(k)) Del(&out, label(k), v);
  }
  return out;
}

auto SummariseLines(const json& rows) -> json {
  json out = json::array();
  std::vector<std::string> dels, adds;
  auto flush = [&] {
    const auto n = std::min(dels.size(), adds.size());
    for (size_t i = 0; i < n; ++i) Mod(&out, "", dels[i], adds[i]);
    for (size_t i = n; i < dels.size(); ++i) Del(&out, "", dels[i]);
    for (size_t i = n; i < adds.size(); ++i) Add(&out, "", adds[i]);
    dels.clear();
    adds.clear();
  };
  for (const auto& r : rows) {
    const auto k = r.value("kind", "");
    const auto t = r.value("text", std::string());
    if (k == "del") {
      if (!adds.empty()) flush();
      if (!IsComment(t)) dels.push_back(Trim(t));
    } else if (k == "add") {
      if (!IsComment(t)) adds.push_back(Trim(t));
    } else {
      flush();
    }
  }
  flush();
  return out;
}

auto SideBySide(const json& rows) -> json {
  json out = json::array();
  auto cell = [](const json& r, bool left) -> json {
    return {{"kind", r.value("kind", "ctx")},
            {"no", left ? r.value("a", 0) : r.value("b", 0)},
            {"text", r.value("text", std::string())}};
  };
  auto notes_of = [](const json& r) {
    return r.contains("notes") ? r["notes"] : json::array();
  };
  std::vector<const json*> dels, adds;
  auto flush = [&] {
    const auto n = std::max(dels.size(), adds.size());
    for (size_t i = 0; i < n; ++i) {
      json pair = {{"kind", "change"}, {"l", nullptr}, {"r", nullptr},
                   {"notes", json::array()}};
      if (i < dels.size()) {
        pair["l"] = cell(*dels[i], true);
        for (const auto& x : notes_of(*dels[i])) pair["notes"].push_back(x);
      }
      if (i < adds.size()) {
        pair["r"] = cell(*adds[i], false);
        for (const auto& x : notes_of(*adds[i])) pair["notes"].push_back(x);
      }
      out.push_back(std::move(pair));
    }
    dels.clear();
    adds.clear();
  };
  for (const auto& r : rows) {
    const auto k = r.value("kind", "");
    if (k == "del") {
      if (!adds.empty()) flush();
      dels.push_back(&r);
    } else if (k == "add") {
      adds.push_back(&r);
    } else {
      flush();
      json pair = {{"kind", k == "gap" ? "gap" : "ctx"},
                   {"l", cell(r, true)},
                   {"r", cell(r, false)},
                   {"notes", notes_of(r)}};
      out.push_back(std::move(pair));
    }
  }
  flush();
  return out;
}

auto StateIcon(std::string_view state) -> std::string {
  if (state == "good") return "check";
  if (state == "bad") return "close";
  if (state == "warn") return "alert";
  if (state == "none") return "minus";
  if (state == "wait") return "clock";
  return "info";
}

auto DecorateGroups(json* groups) -> void {
  for (auto& g : *groups) {
    g["pairs"] = SideBySide(g.value("rows", json::array()));
    for (auto& p : g["pairs"]) {
      p["hl"] = !p["l"].is_null();
      p["hr"] = !p["r"].is_null();
    }
    const auto lang = g.value("lang", std::string());
    g["mode"] = lang == "fwl" ? "split" : lang == "pkt" ? "inline" : "sem";
    bool bad = false, warn = false;
    for (const auto& f : g.value("flags", json::array())) {
      bad = bad || f.value("state", "") == "bad";
      warn = warn || f.value("state", "") == "warn";
    }
    g["mark"] = bad ? "bad" : warn ? "warn" : "";
    if (g.contains("health")) {
      g["health"]["icon"] =
          StateIcon(g["health"].value("state", std::string()));
    }
  }
}

auto DecorateStrip(json* strip) -> void {
  for (auto& c : *strip) {
    c["sicon"] = StateIcon(c.value("state", std::string()));
    // What a narrow strip says: the number alone, or the word when
    // there is none.
    auto value = c.value("value", std::string());
    std::string brief = value;
    if (const auto sp = value.find(' '); sp != std::string::npos) {
      const auto head = value.substr(0, sp);
      const bool number = !head.empty() &&
                          head.find_first_not_of("0123456789/") ==
                              std::string::npos;
      brief = number ? head : value.substr(value.rfind(' ') + 1);
    }
    if (value == "valid") brief = "ok";
    if (c.value("state", "") == "none") brief = "–";
    if (c.value("short", std::string()).empty()) c["short"] = brief;
    for (auto& d : c["detail"]) {
      d["sicon"] = StateIcon(d.value("state", std::string()));
    }
  }
}

auto PickGroup(const json& groups, const std::string& asked)
    -> std::string {
  for (const auto& g : groups) {
    if (!asked.empty() && g.value("id", "") == asked) return asked;
  }
  for (const auto& g : groups) {
    if (!g.value("mark", std::string()).empty()) {
      return g.value("id", std::string());
    }
  }
  return groups.empty() ? std::string()
                        : groups[0].value("id", std::string());
}

auto SummaryText(const json& item) -> std::string {
  const auto kind = item.value("kind", "");
  const auto subject = item.value("subject", std::string());
  if (kind == "mod") {
    return (subject.empty() ? std::string() : subject + " ") +
           item.value("before", std::string()) + " → " +
           item.value("after", std::string());
  }
  const auto text = item.value("text", std::string());
  if (subject.empty()) return text;
  if (text.empty()) return subject;
  return subject + " " + text;
}

// ---- checks on their lines -----------------------------------------------

auto DecidingLine(std::string_view detail) -> int {
  size_t at = 0;
  int found = 0;
  while ((at = detail.find("line ", at)) != std::string_view::npos) {
    at += 5;
    int n = 0;
    size_t k = at;
    while (k < detail.size() && std::isdigit(static_cast<unsigned char>(
                                    detail[k]))) {
      n = n * 10 + (detail[k] - '0');
      ++k;
    }
    if (k > at) found = n;
  }
  return found;
}

namespace {

auto FindGroup(json* groups, const std::string& title) -> json* {
  for (auto& g : *groups) {
    if (g.value("title", "") == title) return &g;
  }
  return nullptr;
}

auto FirstPolicyGroup(json* groups) -> json* {
  for (auto& g : *groups) {
    if (g.value("lang", "") == "fwl") return &g;
  }
  return nullptr;
}

// The row of `g` that is candidate line `line`. With `first_change`,
// only a line the change put in counts, and the first change stands
// in for any other.
auto RowAt(json* g, int line, bool first_change) -> json* {
  json* change = nullptr;
  for (auto& r : (*g)["rows"]) {
    const auto k = r.value("kind", "");
    const bool counts = first_change ? k == "add" : k != "del" && k != "gap";
    if (line > 0 && counts && r.value("b", 0) == line) return &r;
    if (change == nullptr && (k == "add" || k == "del")) change = &r;
  }
  return first_change ? change : nullptr;
}

// The row a failing test is said under: the line that decided it when
// the change put that line in; else the last line the change put in
// above it (what a packet met before it got there), a comment not
// counted; else the first change.
auto RowForTest(json* g, int line) -> json* {
  if (json* r = RowAt(g, line, false); r != nullptr &&
      r->value("kind", "") == "add") {
    return r;
  }
  json* before = nullptr;
  for (auto& r : (*g)["rows"]) {
    if (r.value("kind", "") != "add" || IsComment(r.value("text", ""))) {
      continue;
    }
    if (r.value("b", 0) < line) before = &r;
  }
  return before != nullptr ? before : RowAt(g, 0, true);
}

auto Note(json* g, json* row, const std::string& state,
          const std::string& text, const std::string& source) -> void {
  json note = {{"state", state}, {"text", text}, {"source", source}};
  if (row != nullptr) {
    if (!row->contains("notes")) (*row)["notes"] = json::array();
    (*row)["notes"].push_back(note);
  }
  (*g)["notes"].push_back(std::move(note));
}

auto Flag(json* g, const std::string& state, const std::string& text)
    -> void {
  for (const auto& f : (*g)["flags"]) {
    if (f.value("text", "") == text) return;
  }
  (*g)["flags"].push_back({{"state", state}, {"text", text}});
}

}  // namespace

auto Annotate(json* groups, const CheckInput& in) -> json {
  json unplaced = json::array();
  // The compiler.
  for (const auto& d : in.check.value("diagnostics", json::array())) {
    const auto sev = d.value("severity", std::string("error"));
    const auto state = sev == "error" ? "bad" : "warn";
    const auto file = d.value("file", in.single_file);
    const int line = d.value("line", 0);
    const auto msg = d.value("message", std::string());
    json* g = FindGroup(groups, file);
    if (g == nullptr && !in.single_file.empty() && !d.contains("file")) {
      g = FirstPolicyGroup(groups);
    }
    json* row = g == nullptr ? nullptr : RowAt(g, line, false);
    if (g == nullptr) {
      unplaced.push_back({{"state", state},
                          {"text", std::format("{}:{}: {}", file, line, msg)},
                          {"source", "compile"}});
      continue;
    }
    Note(g, row, state, line > 0 ? std::format("{}:{}: {}", file, line, msg)
                                 : msg,
         "compile");
    Flag(g, state, sev == "error" ? "does not compile" : "compiler warning");
  }
  // The tests.
  std::map<json*, int> failing;
  for (const auto& c : in.test.value("cases", json::array())) {
    if (c.value("pass", true)) continue;
    const auto file = c.value("file", std::string());
    const auto detail = c.value("detail", std::string());
    const auto text =
        std::format("{}: {}", file, detail.empty() ? "fails" : detail);
    const int line = DecidingLine(detail);
    json* g = nullptr;
    json* row = nullptr;
    if (line > 0) {
      const auto [where, at] =
          in.locate ? in.locate(line)
                    : std::pair<std::string, int>{in.single_file, line};
      g = FindGroup(groups, where);
      // The line that decided, where it is a change; otherwise the first
      // change of that file, which is what made the test fail.
      if (g != nullptr) row = RowForTest(g, at);
    }
    if (g == nullptr) {
      auto base = file;
      if (const auto slash = base.rfind('/'); slash != std::string::npos) {
        base = base.substr(slash + 1);
      }
      g = FindGroup(groups, "tests/" + base);
      if (g != nullptr) row = RowAt(g, 0, true);
    }
    if (g == nullptr) {
      g = FirstPolicyGroup(groups);
      if (g != nullptr) row = RowAt(g, 0, true);
    }
    if (g == nullptr) {
      unplaced.push_back({{"state", "bad"}, {"text", text},
                          {"source", "tests"}});
      continue;
    }
    Note(g, row, "bad", text, "tests");
    ++failing[g];
  }
  for (const auto& [g, n] : failing) {
    Flag(g, "bad", std::format("{} test{} fail{}", n, n == 1 ? "" : "s",
                               n == 1 ? "s" : ""));
  }
  // The validator, over the candidate system.yaml.
  for (const auto& d : in.system.value("diagnostics", json::array())) {
    const auto sev = d.value("severity", std::string("error"));
    const auto state = sev == "error" ? "bad" : "warn";
    const int line = d.value("line", 0);
    const auto code = d.value("code", std::string());
    auto text = (code.empty() ? std::string() : code + ": ") +
                d.value("message", std::string());
    if (const auto h = d.value("hint", std::string()); !h.empty()) {
      text += " " + h;
    }
    json* g = nullptr;
    json* row = nullptr;
    for (auto& cand : *groups) {
      if (cand.value("lang", "") != "yaml") continue;
      if (!cand.value("path", std::string()).starts_with("system.yaml")) {
        continue;
      }
      if (json* r = RowAt(&cand, line, false); r != nullptr) {
        g = &cand;
        row = r;
        break;
      }
    }
    if (g == nullptr) {
      unplaced.push_back({{"state", state}, {"text", text},
                          {"source", "system"}});
      continue;
    }
    Note(g, row, state, text, "system");
    Flag(g, state, code.empty() ? std::string(sev) : code);
  }
  return unplaced;
}

auto CheckStrip(const CheckInput& in, bool has_policy, bool has_system,
                const json& services, const json& base) -> json {
  json out = json::array();
  // Compile.
  {
    json c = {{"key", "compile"}, {"icon", "code"}, {"label", "Compile"},
              {"detail", json::array()}};
    if (!has_policy) {
      c["state"] = "none";
      c["value"] = "no policy";
    } else {
      int errors = 0;
      for (const auto& d : in.check.value("diagnostics", json::array())) {
        const bool err = d.value("severity", "error") == "error";
        errors += err ? 1 : 0;
        c["detail"].push_back(
            {{"state", err ? "bad" : "warn"},
             {"label", std::format("{}:{}", d.value("file", in.single_file),
                                   d.value("line", 0))},
             {"text", d.value("message", std::string())}});
      }
      const bool ok = in.check.value("ok", errors == 0);
      c["state"] = ok ? "good" : "bad";
      c["value"] = ok ? std::string("ok")
                      : std::format("{} error{}", std::max(errors, 1),
                                    errors == 1 ? "" : "s");
      if (ok) {
        c["detail"].push_back({{"state", "good"}, {"label", "fwl check"},
                               {"text", "compiles"}});
      }
    }
    out.push_back(std::move(c));
  }
  // Tests.
  {
    json t = {{"key", "tests"}, {"icon", "play"}, {"label", "Tests"},
              {"detail", json::array()}};
    const auto state = in.test.value("state", std::string());
    const int passed = in.test.value("passed", 0);
    const int total = in.test.value("total", 0);
    if (!has_policy) {
      t["state"] = "none";
      t["value"] = "no policy";
    } else if (state == "pass") {
      t["state"] = "good";
      t["value"] = std::format("{}/{}", passed, total);
    } else if (state == "fail") {
      t["state"] = "bad";
      t["value"] = std::format("{}/{}", passed, total);
    } else if (state == "none") {
      t["state"] = "info";
      t["value"] = "none";
    } else if (state == "off" || state == "skipped") {
      t["state"] = "info";
      t["value"] = "off";
    } else {
      t["state"] = "bad";
      t["value"] = "error";
    }
    for (const auto& c : in.test.value("cases", json::array())) {
      const bool pass = c.value("pass", false);
      t["detail"].push_back(
          {{"state", pass ? "good" : "bad"},
           {"label", c.value("file", std::string())},
           {"text", pass ? std::string("passes")
                         : c.value("detail", std::string("fails"))}});
    }
    out.push_back(std::move(t));
  }
  // The system configuration's validator.
  {
    json s = {{"key", "system"}, {"icon", "network"}, {"label", "System"},
              {"detail", json::array()}};
    if (!has_system) {
      s["state"] = "none";
      s["value"] = "unchanged";
    } else {
      const int errors = in.system.value("errors", 0);
      const int warnings = in.system.value("warnings", 0);
      if (errors > 0) {
        s["state"] = "bad";
        s["value"] = std::format("{} error{}", errors, errors == 1 ? "" : "s");
      } else if (warnings > 0) {
        s["state"] = "warn";
        s["value"] = std::format("{} warning{}", warnings,
                                 warnings == 1 ? "" : "s");
      } else {
        s["state"] = "good";
        s["value"] = "valid";
      }
      s["detail"].push_back({{"state", errors > 0 ? "bad" : "good"},
                             {"label", "einheit-f check system"},
                             {"text", errors > 0 ? "refused" : "valid"}});
      for (const auto& d : in.system.value("diagnostics", json::array())) {
        const auto sev = d.value("severity", std::string("error"));
        s["detail"].push_back(
            {{"state", sev == "error" ? "bad" : "warn"},
             {"label", d.value("code", sev)},
             {"text", d.value("message", std::string())}});
      }
    }
    out.push_back(std::move(s));
  }
  // The services the change touches: their own checkers run in f-confd
  // at the apply, before anything is written.
  {
    json v = {{"key", "services"}, {"icon", "service"}, {"label", "Services"},
              {"detail", json::array()}};
    int touched = 0;
    for (const auto& s : services) {
      if (!s.value("touched", false)) continue;
      ++touched;
      v["detail"].push_back(
          {{"state", s.value("state", std::string("info"))},
           {"label", s.value("check", s.value("unit", std::string()))},
           {"text", s.value("text", s.value("name", std::string()))}});
    }
    bool bad = false;
    for (const auto& d : v["detail"]) {
      bad = bad || d.value("state", "") == "bad";
    }
    if (touched == 0) {
      v["state"] = "none";
      v["value"] = "none touched";
    } else {
      v["state"] = bad ? "bad" : "info";
      v["value"] = std::format("{} at apply", touched);
    }
    out.push_back(std::move(v));
  }
  // What the candidate was started from.
  {
    json b = {{"key", "base"}, {"icon", "changes"}, {"label", "Base"}};
    b["state"] = base.value("state", std::string("good"));
    b["value"] = base.value("value", std::string());
    b["detail"] = base.value("detail", json::array());
    b["rebase"] = base.value("rebase", false);
    b["short"] = base.value("short", std::string());
    out.push_back(std::move(b));
  }
  return out;
}

// ---- the ticks -------------------------------------------------------------

ViewedLog::ViewedLog(std::string dir) : dir_(std::move(dir)) {}

auto ViewedLog::Load(const std::string& user) const
    -> std::map<std::string, std::string> {
  if (const auto it = cache_.find(user); it != cache_.end()) {
    return it->second;
  }
  std::map<std::string, std::string> ticks;
  if (!dir_.empty()) {
    std::ifstream in(fs::path(dir_) / (GroupSlug("u", user) + ".json"));
    std::stringstream ss;
    ss << in.rdbuf();
    const auto j = json::parse(ss.str(), nullptr, false);
    if (j.is_object()) {
      for (const auto& [k, v] : j.items()) {
        if (v.is_string()) ticks[k] = v.get<std::string>();
      }
    }
  }
  cache_[user] = ticks;
  return ticks;
}

auto ViewedLog::Store(const std::string& user,
                      const std::map<std::string, std::string>& ticks) const
    -> void {
  cache_[user] = ticks;
  if (dir_.empty()) return;
  std::error_code ec;
  fs::create_directories(dir_, ec);
  const auto path = fs::path(dir_) / (GroupSlug("u", user) + ".json");
  const auto tmp = path.string() + ".tmp";
  {
    std::ofstream out(tmp, std::ios::trunc);
    out << json(ticks).dump();
  }
  fs::rename(tmp, path, ec);
}

auto ViewedLog::Set(const std::string& user, const std::string& id,
                    const std::string& digest, bool on) -> void {
  std::lock_guard<std::mutex> lk(mu_);
  auto ticks = Load(user);
  if (on) {
    ticks[id] = digest;
  } else {
    ticks.erase(id);
  }
  Store(user, ticks);
}

auto ViewedLog::Clear(const std::string& user) -> void {
  std::lock_guard<std::mutex> lk(mu_);
  Store(user, {});
}

auto ViewedLog::Apply(const std::string& user, json* groups) const -> json {
  std::lock_guard<std::mutex> lk(mu_);
  const auto ticks = Load(user);
  int viewed = 0, total = 0;
  for (auto& g : *groups) {
    const auto it = ticks.find(g.value("id", std::string()));
    const bool on = it != ticks.end() &&
                    it->second == g.value("digest", std::string());
    g["viewed"] = on;
    ++total;
    viewed += on ? 1 : 0;
  }
  return {{"viewed", viewed}, {"total", total},
          {"all", total > 0 && viewed == total}};
}

}  // namespace einheit::adapters::fw
