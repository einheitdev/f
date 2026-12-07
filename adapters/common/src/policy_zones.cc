/// @file policy_zones.cc
/// @brief Zone membership as candidate edits. See policy_zones.h.

#include "adapters/fw/policy_zones.h"

#include <algorithm>
#include <cctype>
#include <format>
#include <map>
#include <regex>
#include <set>

namespace einheit::adapters::fw {
namespace {

auto Lines(std::string_view doc) -> std::vector<std::string> {
  std::vector<std::string> out;
  size_t at = 0;
  while (at <= doc.size()) {
    const auto nl = doc.find('\n', at);
    if (nl == std::string_view::npos) {
      if (at < doc.size()) out.emplace_back(doc.substr(at));
      break;
    }
    out.emplace_back(doc.substr(at, nl - at));
    at = nl + 1;
  }
  return out;
}

auto Joined(const std::vector<std::string>& lines) -> std::string {
  std::string out;
  for (const auto& l : lines) {
    out += l;
    out.push_back('\n');
  }
  return out;
}

auto IsZoneName(std::string_view s) -> bool {
  if (s.empty() || s.size() > 63) return false;
  if (std::isalpha(static_cast<unsigned char>(s[0])) == 0 && s[0] != '_') {
    return false;
  }
  return std::all_of(s.begin(), s.end(), [](unsigned char c) {
    return std::isalnum(c) != 0 || c == '_';
  });
}

// `zone <name> = [a, b] { attrs }  # comment` on one line.
struct Decl {
  PolicyZone zone;
  std::string indent;
  /// What follows the closing bracket, as written.
  std::string tail;
};

auto ReadDecls(const std::vector<std::string>& lines) -> std::vector<Decl> {
  static const std::regex kZone(
      R"(^(\s*)zone\s+([A-Za-z_][A-Za-z0-9_]*)\b(.*)$)");
  static const std::regex kList(R"(^\s*=\s*\[([^\]#]*)\](.*)$)");
  static const std::regex kEndpoints(
      R"(^\s*endpoints\s+([A-Za-z_][A-Za-z0-9_]*)\b)");
  static const std::regex kName(R"([A-Za-z_][A-Za-z0-9_.\-]*)");
  std::vector<Decl> out;
  for (size_t i = 0; i < lines.size(); ++i) {
    std::smatch m;
    if (std::regex_search(lines[i], m, kEndpoints)) {
      Decl d;
      d.zone.name = m[1];
      d.zone.endpoints = true;
      d.zone.line = static_cast<int>(i) + 1;
      out.push_back(std::move(d));
      continue;
    }
    if (!std::regex_match(lines[i], m, kZone)) continue;
    Decl d;
    d.indent = m[1];
    d.zone.name = m[2];
    d.zone.line = static_cast<int>(i) + 1;
    const std::string rest = m[3];
    std::smatch l;
    if (std::regex_match(rest, l, kList)) {
      d.zone.editable = true;
      d.tail = l[2];
      const std::string inside = l[1];
      for (std::sregex_iterator it(inside.begin(), inside.end(), kName), end;
           it != end; ++it) {
        d.zone.interfaces.push_back(it->str());
      }
    }
    out.push_back(std::move(d));
  }
  return out;
}

auto Render(const Decl& d) -> std::string {
  std::string list;
  for (const auto& i : d.zone.interfaces) {
    list += (list.empty() ? "" : ", ") + i;
  }
  return std::format("{}zone {} = [{}]{}", d.indent, d.zone.name, list,
                     d.tail);
}

auto List(const std::vector<std::string>& names) -> std::string {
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

// Take `ifaces` out of every declaration that lists one, except
// `keep`. Returns why not, or empty.
auto TakeOut(std::vector<Decl>* decls, const std::vector<std::string>& ifaces,
             const std::string& keep, std::set<size_t>* touched,
             std::map<std::string, std::string>* from) -> std::string {
  const std::set<std::string> want(ifaces.begin(), ifaces.end());
  for (size_t n = 0; n < decls->size(); ++n) {
    auto& d = (*decls)[n];
    if (d.zone.name == keep || d.zone.endpoints) continue;
    std::vector<std::string> left;
    for (const auto& i : d.zone.interfaces) {
      if (want.count(i) > 0) {
        (*from)[i] = d.zone.name;
      } else {
        left.push_back(i);
      }
    }
    if (left.size() == d.zone.interfaces.size()) continue;
    if (!d.zone.editable) {
      return std::format(
          "zone {} is declared over several lines: change it in the editor",
          d.zone.name);
    }
    if (left.empty()) {
      return std::format(
          "that would leave zone {} with no interface, and FWL has no "
          "empty zone. Leave one port in it, or delete the zone and its "
          "@xdp({}) block in the editor.",
          d.zone.name, d.zone.name);
    }
    d.zone.interfaces = std::move(left);
    touched->insert(n);
  }
  return {};
}

auto Checked(const std::vector<std::string>& ifaces)
    -> std::expected<std::vector<std::string>, std::string> {
  std::vector<std::string> out;
  std::set<std::string> seen;
  for (const auto& i : ifaces) {
    if (!IsInterfaceName(i)) {
      return std::unexpected(std::format(
          "the policy cannot name '{}': FWL takes lowercase letters, "
          "digits and _ for an interface. A VLAN sub-interface is not "
          "filtered by itself; put its parent port in the zone and match "
          "pkt.vlan_id",
          i));
    }
    if (seen.insert(i).second) out.push_back(i);
  }
  if (out.empty()) {
    return std::unexpected(std::string("which interfaces?"));
  }
  return out;
}

}  // namespace

auto IsInterfaceName(std::string_view name) -> bool {
  if (name.empty() || name.size() > 15) return false;
  if (std::islower(static_cast<unsigned char>(name[0])) == 0 &&
      name[0] != '_') {
    return false;
  }
  return std::all_of(name.begin(), name.end(), [](unsigned char c) {
    return std::islower(c) != 0 || std::isdigit(c) != 0 || c == '_';
  });
}

auto ReadPolicyZones(std::string_view document) -> std::vector<PolicyZone> {
  std::vector<PolicyZone> out;
  for (auto& d : ReadDecls(Lines(document))) out.push_back(std::move(d.zone));
  return out;
}

auto PolicyZoneOf(std::string_view document, const std::string& iface)
    -> std::string {
  for (const auto& z : ReadPolicyZones(document)) {
    if (std::find(z.interfaces.begin(), z.interfaces.end(), iface) !=
        z.interfaces.end()) {
      return z.name;
    }
  }
  return {};
}

auto AssignInterfaces(std::string_view document, const std::string& zone,
                      const std::vector<std::string>& ifaces)
    -> std::expected<BuilderEdit, std::string> {
  const auto names = Checked(ifaces);
  if (!names) return std::unexpected(names.error());
  auto lines = Lines(document);
  auto decls = ReadDecls(lines);
  const auto target = std::find_if(
      decls.begin(), decls.end(),
      [&](const Decl& d) { return d.zone.name == zone; });
  if (target == decls.end()) {
    return std::unexpected(
        std::format("the policy declares no zone {}", zone));
  }
  if (target->zone.endpoints) {
    return std::unexpected(std::format(
        "{} is an endpoints zone: fd attaches its interfaces as they "
        "appear (einheit-f endpoint attach), the policy does not list "
        "them",
        zone));
  }
  if (!target->zone.editable) {
    return std::unexpected(std::format(
        "zone {} is declared over several lines: change it in the editor",
        zone));
  }
  std::set<size_t> touched;
  std::map<std::string, std::string> from;
  if (const auto why = TakeOut(&decls, *names, zone, &touched, &from);
      !why.empty()) {
    return std::unexpected(why);
  }
  std::vector<std::string> added;
  for (const auto& i : *names) {
    auto& have = target->zone.interfaces;
    if (std::find(have.begin(), have.end(), i) != have.end()) continue;
    have.push_back(i);
    added.push_back(i);
  }
  if (added.empty()) {
    return BuilderEdit{std::string(document), ""};
  }
  touched.insert(static_cast<size_t>(target - decls.begin()));
  for (const auto n : touched) {
    lines[static_cast<size_t>(decls[n].zone.line) - 1] = Render(decls[n]);
  }
  std::set<std::string> sources;
  for (const auto& i : added) {
    const auto it = from.find(i);
    if (it != from.end()) sources.insert(it->second);
  }
  std::string moved;
  for (const auto& s : sources) moved += (moved.empty() ? "" : ", ") + s;
  return BuilderEdit{
      Joined(lines),
      std::format("zone {}: add {}{}", zone, List(added),
                  moved.empty() ? "" : " (out of " + moved + ")")};
}

auto UnassignInterfaces(std::string_view document,
                        const std::vector<std::string>& ifaces)
    -> std::expected<BuilderEdit, std::string> {
  const auto names = Checked(ifaces);
  if (!names) return std::unexpected(names.error());
  auto lines = Lines(document);
  auto decls = ReadDecls(lines);
  std::set<size_t> touched;
  std::map<std::string, std::string> from;
  if (const auto why = TakeOut(&decls, *names, "", &touched, &from);
      !why.empty()) {
    return std::unexpected(why);
  }
  if (touched.empty()) return BuilderEdit{std::string(document), ""};
  for (const auto n : touched) {
    lines[static_cast<size_t>(decls[n].zone.line) - 1] = Render(decls[n]);
  }
  std::vector<std::string> gone;
  for (const auto& [i, _] : from) gone.push_back(i);
  return BuilderEdit{
      Joined(lines),
      std::format("take {} out of the policy's zones: nothing filters "
                  "there any more",
                  List(gone))};
}

auto AddPolicyZone(std::string_view document, const std::string& zone,
                   const std::vector<std::string>& ifaces)
    -> std::expected<BuilderEdit, std::string> {
  if (!IsZoneName(zone)) {
    return std::unexpected(std::string(
        "a zone is named with letters, digits and _, starting with a "
        "letter"));
  }
  const auto names = Checked(ifaces);
  if (!names) {
    return std::unexpected(
        names.error() == "which interfaces?"
            ? std::string("a zone needs at least one interface: select "
                          "the ports it is to hold first")
            : names.error());
  }
  auto lines = Lines(document);
  auto decls = ReadDecls(lines);
  for (const auto& d : decls) {
    if (d.zone.name == zone) {
      return std::unexpected(
          std::format("the policy already declares a zone {}", zone));
    }
  }
  std::set<size_t> touched;
  std::map<std::string, std::string> from;
  if (const auto why = TakeOut(&decls, *names, "", &touched, &from);
      !why.empty()) {
    return std::unexpected(why);
  }
  for (const auto n : touched) {
    lines[static_cast<size_t>(decls[n].zone.line) - 1] = Render(decls[n]);
  }
  Decl fresh;
  fresh.zone.name = zone;
  fresh.zone.interfaces = *names;
  // After the last zone declaration; with none, before the first block.
  size_t at = 0;
  bool have = false;
  for (const auto& d : decls) {
    if (d.zone.endpoints) continue;
    at = static_cast<size_t>(d.zone.line);
    have = true;
  }
  if (!have) {
    at = lines.size();
    for (size_t i = 0; i < lines.size(); ++i) {
      const auto first = lines[i].find_first_not_of(" \t");
      if (first != std::string::npos && lines[i][first] == '@') {
        at = i;
        break;
      }
    }
  }
  lines.insert(lines.begin() + static_cast<std::ptrdiff_t>(at),
               Render(fresh));
  if (!lines.empty() && !lines.back().empty()) lines.emplace_back();
  lines.push_back(std::format("@xdp({})", zone));
  lines.emplace_back("default drop");
  return BuilderEdit{
      Joined(lines),
      std::format("new zone {} = [{}], dropping everything until it has "
                  "rules",
                  zone, List(*names))};
}

auto RemovePolicyZone(std::string_view document, const std::string& zone)
    -> std::expected<BuilderEdit, std::string> {
  auto lines = Lines(document);
  const auto decls = ReadDecls(lines);
  const Decl* decl = nullptr;
  for (const auto& d : decls) {
    if (d.zone.name == zone) decl = &d;
  }
  if (decl == nullptr) {
    std::string have;
    for (const auto& d : decls) {
      have += (have.empty() ? "" : ", ") + d.zone.name;
    }
    return std::unexpected(std::format(
        "the policy declares no zone {}{}", zone,
        have.empty() ? std::string() : " (it declares " + have + ")"));
  }
  if (decl->zone.endpoints) {
    return std::unexpected(std::format(
        "{} is an endpoints zone: its blocks are edited in the editor",
        zone));
  }
  if (!decl->zone.editable) {
    return std::unexpected(std::format(
        "zone {} is declared over several lines: change it in the editor",
        zone));
  }
  // The zone's own blocks: from `@<hook>(zone)` to the line before the
  // next block header, with the comment directly above the header.
  static const std::regex kHeader(
      R"(^\s*@[A-Za-z_]+\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\))");
  std::vector<bool> gone(lines.size(), false);
  gone[static_cast<size_t>(decl->zone.line) - 1] = true;
  std::string current;
  for (size_t i = 0; i < lines.size(); ++i) {
    std::smatch m;
    if (std::regex_search(lines[i], m, kHeader)) {
      current = m[1];
      if (current == zone) {
        for (size_t up = i; up-- > 0;) {
          const auto first = lines[up].find_first_not_of(" \t");
          if (first == std::string::npos || lines[up][first] != '#') break;
          gone[up] = true;
        }
      }
    }
    if (current == zone) gone[i] = true;
  }
  // Whatever is left and still says the zone's name as a word.
  const std::regex word("\\b" + zone + "\\b");
  std::string users;
  int count = 0;
  for (size_t i = 0; i < lines.size(); ++i) {
    if (gone[i]) continue;
    const auto code = lines[i].substr(0, lines[i].find('#'));
    if (!std::regex_search(code, word)) continue;
    if (++count <= 3) {
      const auto first = code.find_first_not_of(" \t");
      users += std::format("{}line {}: {}", users.empty() ? "" : "; ",
                           i + 1, code.substr(first));
    }
  }
  if (count > 0) {
    return std::unexpected(std::format(
        "zone {} is still named by {} other line(s) ({}{}). Remove or "
        "change them first: without the zone they would not compile",
        zone, count, users, count > 3 ? "; ..." : ""));
  }
  std::vector<std::string> kept;
  for (size_t i = 0; i < lines.size(); ++i) {
    if (gone[i]) continue;
    // No run of blank lines where the block was.
    if (lines[i].empty() && !kept.empty() && kept.back().empty()) continue;
    kept.push_back(lines[i]);
  }
  while (kept.size() > 1 && kept.back().empty() &&
         kept[kept.size() - 2].empty()) {
    kept.pop_back();
  }
  return BuilderEdit{
      Joined(kept),
      std::format("delete zone {} = [{}] and its rules", zone,
                  List(decl->zone.interfaces))};
}

auto ExpandInterfaces(const std::vector<std::string>& words)
    -> std::expected<std::vector<std::string>, std::string> {
  static const std::regex kRange(
      R"(^([A-Za-z_][A-Za-z0-9_]*?)(\d+)-([A-Za-z_][A-Za-z0-9_]*?)(\d+)$)");
  std::vector<std::string> out;
  std::set<std::string> seen;
  auto add = [&](const std::string& name) {
    if (seen.insert(name).second) out.push_back(name);
  };
  for (const auto& raw : words) {
    // A list may be typed with commas.
    std::string word = raw;
    while (!word.empty() && word.back() == ',') word.pop_back();
    if (word.empty()) continue;
    std::smatch m;
    if (!std::regex_match(word, m, kRange)) {
      add(word);
      continue;
    }
    if (m[1] != m[3]) {
      return std::unexpected(std::format(
          "'{}' is not a range: both ends have to be the same name with "
          "a number, as in eth1-eth24",
          word));
    }
    const std::string lo_text = m[2];
    const std::string hi_text = m[4];
    if (lo_text.size() > 6 || hi_text.size() > 6) {
      return std::unexpected(
          std::format("'{}' is not a range of ports", word));
    }
    const int lo = std::stoi(lo_text);
    const int hi = std::stoi(hi_text);
    if (lo > hi) {
      return std::unexpected(std::format(
          "'{}' runs backwards: write the lower port first, {}{}-{}{}",
          word, m[1].str(), hi, m[1].str(), lo));
    }
    if (hi - lo >= 256) {
      return std::unexpected(std::format(
          "'{}' is {} ports, and a range is at most 256", word,
          hi - lo + 1));
    }
    for (int n = lo; n <= hi; ++n) add(m[1].str() + std::to_string(n));
  }
  if (out.empty()) return std::unexpected(std::string("which interfaces?"));
  return out;
}

}  // namespace einheit::adapters::fw
