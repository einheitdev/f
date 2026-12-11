/// @file edit.cc
/// @brief Targeted, comment-preserving edits to the system config.

#include "f/sysconfig/edit.h"

#include <algorithm>
#include <cstddef>
#include <format>
#include <optional>
#include <sstream>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "f/sysconfig/editors.h"
#include "f/sysconfig/net.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/validate.h"
#include "f/sysconfig/yaml_shape.h"

namespace f::sysconfig {
namespace {

using Lines = std::vector<std::string>;

auto SplitLines(std::string_view text) -> Lines {
  Lines out;
  std::string cur;
  for (char c : text) {
    if (c == '\n') {
      out.push_back(cur);
      cur.clear();
    } else {
      cur.push_back(c);
    }
  }
  // A trailing newline means the last line is empty; keep the
  // distinction so the rebuilt document ends the same way.
  out.push_back(cur);
  return out;
}

auto Join(const Lines& lines) -> std::string {
  std::string out;
  for (std::size_t i = 0; i < lines.size(); ++i) {
    out += lines[i];
    if (i + 1 < lines.size()) out += '\n';
  }
  return out;
}

auto Indent(const std::string& line) -> std::size_t {
  std::size_t n = 0;
  while (n < line.size() && line[n] == ' ') ++n;
  return n;
}

auto IsBlankOrComment(const std::string& line) -> bool {
  auto n = Indent(line);
  return n >= line.size() || line[n] == '#';
}

/// Index of the line declaring top-level key `key`, or npos.
auto FindTopLevelKey(const Lines& lines, const std::string& key)
    -> std::size_t {
  for (std::size_t i = 0; i < lines.size(); ++i) {
    if (IsBlankOrComment(lines[i])) continue;
    if (Indent(lines[i]) != 0) continue;
    auto colon = lines[i].find(':');
    if (colon == std::string::npos) continue;
    if (lines[i].substr(0, colon) == key) return i;
  }
  return std::string::npos;
}

/// The half-open line range of the block nested under `header`.
auto BlockRange(const Lines& lines, std::size_t header)
    -> std::pair<std::size_t, std::size_t> {
  const auto base = Indent(lines[header]);
  std::size_t end = header + 1;
  for (std::size_t i = header + 1; i < lines.size(); ++i) {
    if (IsBlankOrComment(lines[i])) continue;
    if (Indent(lines[i]) <= base) break;
    end = i + 1;
  }
  return {header + 1, end};
}

/// Index of the line declaring `name` inside [from, to), or npos.
auto FindChildKey(const Lines& lines, std::size_t from,
                  std::size_t to, const std::string& name)
    -> std::size_t {
  std::size_t child_indent = 0;
  for (std::size_t i = from; i < to; ++i) {
    if (IsBlankOrComment(lines[i])) continue;
    if (child_indent == 0) child_indent = Indent(lines[i]);
    if (Indent(lines[i]) != child_indent) continue;
    auto colon = lines[i].find(':');
    if (colon == std::string::npos) continue;
    auto key = lines[i].substr(child_indent,
                               colon - child_indent);
    if (key == name) return i;
  }
  return std::string::npos;
}

/// Where a YAML sequence item begins and ends, half-open.
struct ItemRange {
  std::size_t begin = 0;
  std::size_t end = 0;
  /// Column of the `-`.
  std::size_t dash_indent = 0;
};

/// The sequence items nested in [from, to). An item starts at a line
/// whose first non-space character is `-` and runs to the next such
/// line at the same indent.
auto SequenceItems(const Lines& lines, std::size_t from,
                   std::size_t to) -> std::vector<ItemRange> {
  std::vector<ItemRange> items;
  std::size_t dash_indent = std::string::npos;
  for (std::size_t i = from; i < to; ++i) {
    if (IsBlankOrComment(lines[i])) continue;
    auto n = Indent(lines[i]);
    if (n >= lines[i].size() || lines[i][n] != '-') continue;
    if (dash_indent == std::string::npos) dash_indent = n;
    if (n != dash_indent) continue;
    if (!items.empty()) items.back().end = i;
    items.push_back({i, to, n});
  }
  if (!items.empty()) items.back().end = to;
  return items;
}

/// The value of `key` inside a sequence item, or nullopt.
///
/// The first key of an item shares the `- ` line, so the item's key
/// indent is the dash column plus two — not the indent of the first
/// line, which would be the dash itself.
auto ItemKeyLine(const Lines& lines, const ItemRange& item,
                 const std::string& key) -> std::size_t {
  const auto key_indent = item.dash_indent + 2;
  for (std::size_t i = item.begin; i < item.end; ++i) {
    if (IsBlankOrComment(lines[i])) continue;
    std::string body = lines[i];
    std::size_t start = Indent(body);
    if (i == item.begin) {
      // "  - zone: lan" -> the key starts after the dash and a space.
      if (start < body.size() && body[start] == '-') {
        start = start + 1;
        while (start < body.size() && body[start] == ' ') ++start;
      }
    } else if (start != key_indent) {
      continue;
    }
    auto colon = body.find(':', start);
    if (colon == std::string::npos) continue;
    if (body.substr(start, colon - start) == key) return i;
  }
  return std::string::npos;
}

auto ValueAfterColon(const std::string& line) -> std::string {
  auto colon = line.find(':');
  if (colon == std::string::npos) return "";
  auto v = line.substr(colon + 1);
  auto b = v.find_first_not_of(" \t");
  if (b == std::string::npos) return "";
  auto e = v.find_last_not_of(" \t\r");
  auto out = v.substr(b, e - b + 1);
  if (out.size() >= 2 && (out.front() == '"' || out.front() == '\'') &&
      out.back() == out.front()) {
    out = out.substr(1, out.size() - 2);
  }
  return out;
}

/// The option number a line of an `options:` block is keyed by
/// (`66: "x"`, `"66": x`), or 0.
auto OptionCodeOf(const std::string& line) -> int {
  auto colon = line.find(':');
  if (colon == std::string::npos) return 0;
  std::string key = line.substr(0, colon);
  std::string digits;
  for (char c : key) {
    if (c == ' ' || c == '\t' || c == '"' || c == '\'') continue;
    if (c < '0' || c > '9') return 0;
    digits.push_back(c);
  }
  if (digits.empty() || digits.size() > 3) return 0;
  return std::stoi(digits);
}

/// The line range of the block nested under a key line inside an item.
/// `base` is the key's own column, passed in rather than measured: a
/// key that shares the `- ` line is indented to the dash, and measuring
/// would swallow every sibling key of the item.
auto KeyBlockRange(const Lines& lines, std::size_t key_line,
                   std::size_t base, std::size_t limit)
    -> std::pair<std::size_t, std::size_t> {
  std::size_t end = key_line + 1;
  for (std::size_t i = key_line + 1; i < limit; ++i) {
    if (IsBlankOrComment(lines[i])) continue;
    if (Indent(lines[i]) <= base) break;
    end = i + 1;
  }
  return {key_line + 1, end};
}

/// Re-parse the edited document. An edit that does not parse, or that
/// did not take, is refused rather than returned.
/// Which key an address belongs under.
///
/// One verb for both families, the way `ip addr add` takes either:
/// asking an operator to remember a second verb for the second
/// protocol is asking them to remember which protocol they are in.
/// A colon is the only thing that distinguishes them and no v4
/// literal holds one.
auto AddressKeyFor(const std::string& address) -> std::string {
  return address.find(':') != std::string::npos ? "address6"
                                                : "address";
}

auto Verify(const std::string& text, const std::string& iface,
            const std::string& address)
    -> std::expected<std::string, std::string> {
  auto parsed = ParseSystemConfigString(text);
  if (!parsed) {
    std::string why;
    for (const auto& d : parsed.error().diagnostics) {
      if (!why.empty()) why += "; ";
      why += d.Format();
    }
    return std::unexpected(std::format(
        "the edit would not parse ({}) — nothing was changed", why));
  }
  for (const auto& i : parsed->interfaces) {
    if (i.name != iface) continue;
    const bool ok =
        address == "dhcp"
            ? i.mode == AddressMode::kDhcpClient
        : address.empty() || address == "none"
            ? i.mode == AddressMode::kUnconfigured
        : AddressKeyFor(address) == "address6"
            ? i.address6 == address
            : i.address == address;
    if (!ok) {
      return std::unexpected(
          "the edit did not take — nothing was changed");
    }
    return text;
  }
  return std::unexpected(std::format(
      "interface '{}' is not in the edited document", iface));
}

}  // namespace

auto SetInterfaceAddress(std::string_view document,
                         const std::string& iface,
                         const std::string& address,
                         const InterfaceSeed& seed)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  if (iface.empty()) {
    return std::unexpected("no interface named");
  }
  auto lines = SplitLines(document);

  auto ifaces = FindTopLevelKey(lines, "interfaces");
  if (ifaces == std::string::npos) {
    if (seed.mac.empty()) {
      return std::unexpected(std::format(
          "the system configuration declares no interfaces and "
          "'{}' has no hardware address to pin a name to",
          iface));
    }
    // Append the section; a name with no hardware identity behind it
    // is exactly what the model refuses, so it is seeded with one.
    if (!lines.empty() && !lines.back().empty()) lines.push_back("");
    lines.push_back("interfaces:");
    lines.push_back(std::format("  {}:", iface));
    lines.push_back(std::format("    mac: \"{}\"", seed.mac));
    lines.push_back(std::format("    {}: {}",
                                AddressKeyFor(address), address));
    lines.push_back("");
    return Verify(Join(lines), iface, address);
  }

  auto [begin, end] = BlockRange(lines, ifaces);
  auto entry = FindChildKey(lines, begin, end, iface);
  if (entry == std::string::npos) {
    if (seed.mac.empty()) {
      return std::unexpected(std::format(
          "interface '{}' is not declared and has no hardware "
          "address to pin a name to — declare it in the system "
          "configuration first",
          iface));
    }
    std::size_t child_indent = 2;
    for (std::size_t i = begin; i < end; ++i) {
      if (IsBlankOrComment(lines[i])) continue;
      child_indent = Indent(lines[i]);
      break;
    }
    const std::string pad(child_indent, ' ');
    const std::string pad2(child_indent * 2, ' ');
    Lines block = {
        std::format("{}{}:", pad, iface),
        std::format("{}mac: \"{}\"", pad2, seed.mac),
        // The key is the family's: an IPv6 address under `address:`
        // is a line the parser reads as a malformed IPv4 one.
        std::format("{}{}: {}", pad2, AddressKeyFor(address), address),
    };
    lines.insert(lines.begin() + static_cast<long>(end),
                 block.begin(), block.end());
    return Verify(Join(lines), iface, address);
  }

  auto [body_begin, body_end] = BlockRange(lines, entry);
  const std::string key = AddressKeyFor(address);
  auto addr_line = FindChildKey(lines, body_begin, body_end, key);
  if (addr_line != std::string::npos) {
    const std::string pad(Indent(lines[addr_line]), ' ');
    lines[addr_line] = std::format("{}{}: {}", pad, key, address);
  } else {
    std::size_t pad_n = Indent(lines[entry]) + 2;
    for (std::size_t i = body_begin; i < body_end; ++i) {
      if (IsBlankOrComment(lines[i])) continue;
      pad_n = Indent(lines[i]);
      break;
    }
    const std::string pad(pad_n, ' ');
    lines.insert(lines.begin() + static_cast<long>(body_end),
                 std::format("{}{}: {}", pad, key, address));
  }
  return Verify(Join(lines), iface, address);
}

auto ClearInterfaceAddress(std::string_view document,
                           const std::string& iface)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto lines = SplitLines(document);
  auto ifaces = FindTopLevelKey(lines, "interfaces");
  if (ifaces == std::string::npos) {
    return std::unexpected(
        "the system configuration declares no interfaces");
  }
  auto [begin, end] = BlockRange(lines, ifaces);
  auto entry = FindChildKey(lines, begin, end, iface);
  if (entry == std::string::npos) {
    return std::unexpected(std::format(
        "interface '{}' is not declared in the system "
        "configuration",
        iface));
  }
  auto [body_begin, body_end] = BlockRange(lines, entry);
  auto addr_line =
      FindChildKey(lines, body_begin, body_end, "address");
  if (addr_line != std::string::npos) {
    lines.erase(lines.begin() + static_cast<long>(addr_line));
  }
  return Verify(Join(lines), iface, "none");
}

namespace {

/// Whether two CIDRs of one family name the same address and prefix,
/// however each is spelled (`2001:DB8::1/64` is `2001:db8:0::1/64`).
/// Text that does not parse is compared as text.
auto SameCidr(const std::string& a, const std::string& b) -> bool {
  if (a == b) return true;
  if (a.find(':') != std::string::npos) {
    auto pa = ParseCidr6(a);
    auto pb = ParseCidr6(b);
    return pa && pb && pa->addr == pb->addr && pa->bits == pb->bits;
  }
  auto pa = ParseCidr4(a);
  auto pb = ParseCidr4(b);
  return pa && pb && pa->addr == pb->addr && pa->bits == pb->bits;
}

}  // namespace

auto RemoveInterfaceAddress(std::string_view document,
                            const std::string& iface,
                            const std::string& cidr)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto lines = SplitLines(document);
  auto ifaces = FindTopLevelKey(lines, "interfaces");
  if (ifaces == std::string::npos) {
    return std::unexpected(
        "the system configuration declares no interfaces");
  }
  auto [begin, end] = BlockRange(lines, ifaces);
  auto entry = FindChildKey(lines, begin, end, iface);
  if (entry == std::string::npos) {
    return std::unexpected(std::format(
        "interface '{}' is not declared in the system "
        "configuration",
        iface));
  }
  auto [body_begin, body_end] = BlockRange(lines, entry);
  const auto v4_line =
      FindChildKey(lines, body_begin, body_end, "address");
  const auto v6_line =
      FindChildKey(lines, body_begin, body_end, "address6");
  const std::string v4 = v4_line == std::string::npos
                             ? std::string()
                             : ValueAfterColon(lines[v4_line]);
  const std::string v6 = v6_line == std::string::npos
                             ? std::string()
                             : ValueAfterColon(lines[v6_line]);
  // `address: none` is a line that says there is no address.
  const bool has4 = !v4.empty() && v4 != "none";
  const bool has6 = !v6.empty();
  auto carried = [&]() -> std::string {
    if (has4 && has6) return std::format("{} and {}", v4, v6);
    if (has4) return v4;
    if (has6) return v6;
    return "no address";
  };

  std::size_t victim = std::string::npos;
  if (cidr.empty()) {
    if (has4 && has6) {
      return std::unexpected(std::format(
          "interface '{}' has two addresses, {} and {}, and "
          "`no address {}` does not say which. Nothing was changed. "
          "Name one: `no address {} {}` or `no address {} {}`",
          iface, v4, v6, iface, iface, v4, iface, v6));
    }
    if (!has4 && !has6) {
      return std::unexpected(std::format(
          "interface '{}' has no address in the system "
          "configuration, so there is nothing to remove. `show "
          "system` lists what each interface carries",
          iface));
    }
    victim = has4 ? v4_line : v6_line;
  } else {
    const bool want6 = AddressKeyFor(cidr) == "address6";
    const bool match = want6 ? (has6 && SameCidr(v6, cidr))
                             : (has4 && SameCidr(v4, cidr));
    if (!match) {
      return std::unexpected(std::format(
          "{} is not configured on interface '{}', which has {}. "
          "Nothing was changed.{}",
          cidr, iface, carried(),
          has4 || has6
              ? std::format(" To remove what it has: `no address "
                            "{} {}`",
                            iface, want6 && has6 ? v6
                                   : !want6 && has4 ? v4
                                   : has4 ? v4 : v6)
              : std::string()));
    }
    victim = want6 ? v6_line : v4_line;
  }
  lines.erase(lines.begin() + static_cast<long>(victim));
  auto text = Join(lines);
  auto parsed = ParseSystemConfigString(text);
  if (!parsed) {
    std::string why;
    for (const auto& d : parsed.error().diagnostics) {
      if (!why.empty()) why += "; ";
      why += d.Format();
    }
    return std::unexpected(std::format(
        "the edit would not parse ({}). Nothing was changed", why));
  }
  return text;
}

namespace {

/// Re-parse the edited document and hand it back, or say why it will
/// not parse. Every edit in this file goes through a re-parse before
/// it reaches a caller who is about to install it; this is the half
/// that is the same for all of them.
auto Reparse(const std::string& text)
    -> std::expected<SystemConfig, std::string> {
  auto parsed = ParseSystemConfigString(text);
  if (parsed) return *parsed;
  std::string why;
  for (const auto& d : parsed.error().diagnostics) {
    if (!why.empty()) why += "; ";
    why += d.Format();
  }
  return std::unexpected(std::format(
      "the edit would not parse ({}) — nothing was changed", why));
}

/// The stance the model read back for `zone`, as its config spelling.
auto StanceSpelling(Ipv6Stance s) -> std::string {
  switch (s) {
    case Ipv6Stance::kRouterAdvertise: return "ra";
    case Ipv6Stance::kFull: return "full";
    case Ipv6Stance::kOff: break;
  }
  return "off";
}

/// The zone must be there, and — when the caller named one — carrying
/// exactly the stance that was asked for.
auto VerifyZone(const std::string& text, const std::string& zone,
                const std::string& ipv6)
    -> std::expected<std::string, std::string> {
  auto parsed = Reparse(text);
  if (!parsed) return std::unexpected(parsed.error());
  const auto* z = parsed->FindZone(zone);
  if (z == nullptr) {
    return std::unexpected(
        "the edit did not take — nothing was changed");
  }
  if (!ipv6.empty() && StanceSpelling(z->ipv6) != ipv6) {
    return std::unexpected(std::format(
        "the edit did not take: zone '{}' still reads '{}' — "
        "nothing was changed",
        zone, StanceSpelling(z->ipv6)));
  }
  return text;
}

/// The zone must be gone.
auto VerifyZoneAbsent(const std::string& text,
                      const std::string& zone)
    -> std::expected<std::string, std::string> {
  auto parsed = Reparse(text);
  if (!parsed) return std::unexpected(parsed.error());
  if (parsed->FindZone(zone) != nullptr) {
    return std::unexpected(std::format(
        "zone '{}' is still declared — nothing was changed", zone));
  }
  return text;
}

/// The interface must be there, in exactly `zone` (empty for none).
auto VerifyInterfaceZone(const std::string& text,
                         const std::string& iface,
                         const std::string& zone)
    -> std::expected<std::string, std::string> {
  auto parsed = Reparse(text);
  if (!parsed) return std::unexpected(parsed.error());
  const auto* i = parsed->FindInterface(iface);
  if (i == nullptr) {
    return std::unexpected(std::format(
        "interface '{}' is not in the edited document", iface));
  }
  if (i->zone != zone) {
    return std::unexpected(std::format(
        "the edit did not take: '{}' is in zone '{}' — nothing was "
        "changed",
        iface, i->zone.empty() ? "(none)" : i->zone));
  }
  return text;
}

/// Where a new top-level section should go: before the first
/// top-level key, so it lands above `interfaces:` and `services:`
/// rather than after the DHCP reservations. A document with no
/// top-level key at all gets it appended.
auto FirstTopLevelKeyLine(const Lines& lines) -> std::size_t {
  for (std::size_t i = 0; i < lines.size(); ++i) {
    if (IsBlankOrComment(lines[i])) continue;
    if (Indent(lines[i]) != 0) continue;
    if (lines[i].find(':') != std::string::npos) return i;
  }
  return std::string::npos;
}

/// Set `key: value` inside the block of a map entry, replacing the
/// line if it is there and inserting it at the end of the body if it
/// is not. `entry` is the line declaring the entry.
auto SetEntryKey(Lines* lines, std::size_t entry,
                 const std::string& key, const std::string& value)
    -> void {
  auto [body_begin, body_end] = BlockRange(*lines, entry);
  auto at = FindChildKey(*lines, body_begin, body_end, key);
  if (at != std::string::npos) {
    const std::string pad(Indent((*lines)[at]), ' ');
    (*lines)[at] = std::format("{}{}: {}", pad, key, value);
    return;
  }
  std::size_t pad_n = Indent((*lines)[entry]) + 2;
  for (std::size_t i = body_begin; i < body_end; ++i) {
    if (IsBlankOrComment((*lines)[i])) continue;
    pad_n = Indent((*lines)[i]);
    break;
  }
  const std::string pad(pad_n, ' ');
  lines->insert(lines->begin() + static_cast<long>(body_end),
                std::format("{}{}: {}", pad, key, value));
}

/// Re-parse, and hand back the model's view of the reservation for
/// `mac`. Same rule as the interface edits: nothing goes back to a
/// caller who is about to install it until it has been read again.
auto ReparseReservation(const std::string& text,
                        const std::string& mac,
                        std::optional<std::string>* found)
    -> std::expected<void, std::string> {
  auto parsed = ParseSystemConfigString(text);
  if (!parsed) {
    std::string why;
    for (const auto& d : parsed.error().diagnostics) {
      if (!why.empty()) why += "; ";
      why += d.Format();
    }
    return std::unexpected(std::format(
        "the edit would not parse ({}) — nothing was changed", why));
  }
  for (const auto& d : parsed->dhcp) {
    for (const auto& r : d.reservations) {
      if (r.mac == mac) {
        *found = r.address;
        return {};
      }
    }
  }
  *found = std::nullopt;
  return {};
}

/// The reservation must exist, at exactly this address.
auto VerifyReservationPresent(const std::string& text,
                              const std::string& mac,
                              const std::string& address)
    -> std::expected<std::string, std::string> {
  std::optional<std::string> found;
  if (auto r = ReparseReservation(text, mac, &found); !r) {
    return std::unexpected(r.error());
  }
  if (!found || *found != address) {
    return std::unexpected(
        "the edit did not take — nothing was changed");
  }
  return text;
}

/// The reservation must be gone.
auto VerifyReservationAbsent(const std::string& text,
                             const std::string& mac)
    -> std::expected<std::string, std::string> {
  std::optional<std::string> found;
  if (auto r = ReparseReservation(text, mac, &found); !r) {
    return std::unexpected(r.error());
  }
  if (found) {
    return std::unexpected(
        "the reservation is still there — nothing was changed");
  }
  return text;
}

/// Locate the `services: dhcp:` sequence, or say why it is not there.
struct DhcpSequence {
  std::size_t begin = 0;
  std::size_t end = 0;
};

auto FindDhcpSequence(const Lines& lines)
    -> std::expected<DhcpSequence, std::string> {
  auto services = FindTopLevelKey(lines, "services");
  if (services == std::string::npos) {
    return std::unexpected(
        "the system configuration declares no services");
  }
  auto [sbegin, send] = BlockRange(lines, services);
  auto dhcp = FindChildKey(lines, sbegin, send, "dhcp");
  if (dhcp == std::string::npos) {
    return std::unexpected(
        "no DHCP server is declared in the system configuration");
  }
  auto [dbegin, dend] = KeyBlockRange(lines, dhcp, Indent(lines[dhcp]),
                                      send);
  return DhcpSequence{dbegin, dend};
}

}  // namespace

auto SetDhcpReservation(std::string_view document,
                        const std::string& zone,
                        const std::string& mac,
                        const std::string& address,
                        const std::string& hostname)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  if (!IsMacAddress(mac)) {
    return std::unexpected(std::format(
        "'{}' is not a MAC address — a reservation is keyed by the "
        "client's hardware address",
        mac));
  }
  const auto norm = NormalizeMac(mac);
  if (!ParseIpv4(address)) {
    return std::unexpected(std::format(
        "'{}' is not an IPv4 address", address));
  }

  auto lines = SplitLines(document);
  auto seq = FindDhcpSequence(lines);
  if (!seq) return std::unexpected(seq.error());

  auto items = SequenceItems(lines, seq->begin, seq->end);
  const ItemRange* target = nullptr;
  std::vector<std::string> zones_seen;
  for (const auto& it : items) {
    auto zl = ItemKeyLine(lines, it, "zone");
    if (zl == std::string::npos) continue;
    auto name = ValueAfterColon(lines[zl]);
    zones_seen.push_back(name);
    if (name == zone) target = &it;
  }
  if (target == nullptr) {
    std::string list;
    for (const auto& z : zones_seen) {
      if (!list.empty()) list += ", ";
      list += z;
    }
    return std::unexpected(std::format(
        "no DHCP server is bound to zone '{}'{}", zone,
        list.empty() ? "" : std::format(" (declared: {})", list)));
  }

  const auto key_indent = target->dash_indent + 2;
  const std::string key_pad(key_indent, ' ');
  auto res_line = ItemKeyLine(lines, *target, "reservations");

  if (res_line == std::string::npos) {
    // No reservations block yet: open one at the end of this server's
    // body, leaving every other key where it was.
    Lines block = {
        std::format("{}reservations:", key_pad),
        std::format("{}  - mac: \"{}\"", key_pad, norm),
        std::format("{}    address: {}", key_pad, address),
    };
    if (!hostname.empty()) {
      block.push_back(
          std::format("{}    hostname: {}", key_pad, hostname));
    }
    // Skip trailing blank lines so the block lands inside the item and
    // not after the blank line that separates it from the next.
    auto at = target->end;
    while (at > target->begin && IsBlankOrComment(lines[at - 1]) &&
           Indent(lines[at - 1]) >= lines[at - 1].size()) {
      --at;
    }
    lines.insert(lines.begin() + static_cast<long>(at), block.begin(),
                 block.end());
    return VerifyReservationPresent(Join(lines), norm, address);
  }

  auto [rbegin, rend] =
      KeyBlockRange(lines, res_line, key_indent, target->end);
  auto entries = SequenceItems(lines, rbegin, rend);
  for (const auto& e : entries) {
    auto ml = ItemKeyLine(lines, e, "mac");
    if (ml == std::string::npos) continue;
    if (NormalizeMac(ValueAfterColon(lines[ml])) != norm) continue;
    // Editing in place keeps whatever the operator wrote beside it.
    // Every line index is resolved before anything moves, and the
    // edits are then applied from the bottom up so the earlier indices
    // stay valid.
    const std::string epad(e.dash_indent + 2, ' ');
    auto al = ItemKeyLine(lines, e, "address");
    auto hl = hostname.empty() ? std::string::npos
                               : ItemKeyLine(lines, e, "hostname");
    struct Insert {
      std::size_t at;
      std::string text;
    };
    std::vector<Insert> inserts;
    if (al != std::string::npos) {
      lines[al] = std::format("{}address: {}", epad, address);
    } else {
      inserts.push_back({e.end, std::format("{}address: {}", epad,
                                            address)});
    }
    if (!hostname.empty()) {
      if (hl != std::string::npos) {
        lines[hl] = std::format("{}hostname: {}", epad, hostname);
      } else {
        inserts.push_back({e.end, std::format("{}hostname: {}", epad,
                                              hostname)});
      }
    }
    for (auto it = inserts.rbegin(); it != inserts.rend(); ++it) {
      lines.insert(lines.begin() + static_cast<long>(it->at),
                   it->text);
    }
    return VerifyReservationPresent(Join(lines), norm, address);
  }

  // A reservations block that does not mention this MAC: append.
  std::size_t entry_indent = key_indent + 2;
  if (!entries.empty()) entry_indent = entries.front().dash_indent;
  const std::string epad(entry_indent, ' ');
  Lines block = {
      std::format("{}- mac: \"{}\"", epad, norm),
      std::format("{}  address: {}", epad, address),
  };
  if (!hostname.empty()) {
    block.push_back(std::format("{}  hostname: {}", epad, hostname));
  }
  lines.insert(lines.begin() + static_cast<long>(rend), block.begin(),
               block.end());
  return VerifyReservationPresent(Join(lines), norm, address);
}

auto ClearDhcpReservation(std::string_view document,
                          const std::string& mac)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  if (!IsMacAddress(mac)) {
    return std::unexpected(
        std::format("'{}' is not a MAC address", mac));
  }
  const auto norm = NormalizeMac(mac);
  auto lines = SplitLines(document);
  auto seq = FindDhcpSequence(lines);
  if (!seq) return std::unexpected(seq.error());

  for (const auto& item : SequenceItems(lines, seq->begin, seq->end)) {
    auto res_line = ItemKeyLine(lines, item, "reservations");
    if (res_line == std::string::npos) continue;
    auto [rbegin, rend] = KeyBlockRange(
        lines, res_line, item.dash_indent + 2, item.end);
    auto entries = SequenceItems(lines, rbegin, rend);
    for (const auto& e : entries) {
      auto ml = ItemKeyLine(lines, e, "mac");
      if (ml == std::string::npos) continue;
      if (NormalizeMac(ValueAfterColon(lines[ml])) != norm) continue;
      lines.erase(lines.begin() + static_cast<long>(e.begin),
                  lines.begin() + static_cast<long>(e.end));
      // An empty `reservations:` key parses as null, which the model
      // reads as no reservations — but it reads as an unfinished edit
      // to a human, so take the key with the last entry.
      if (entries.size() == 1) {
        lines.erase(lines.begin() + static_cast<long>(res_line));
      }
      return VerifyReservationAbsent(Join(lines), norm);
    }
  }
  return std::unexpected(std::format(
      "no reservation for {} in the system configuration", norm));
}

auto SetZone(std::string_view document, const std::string& zone,
             const std::string& ipv6)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  if (zone.empty()) return std::unexpected("no zone named");
  if (!ipv6.empty() && ipv6 != "off" && ipv6 != "ra" &&
      ipv6 != "full") {
    return std::unexpected(std::format(
        "'{}' is not an IPv6 stance — it is one of off, ra, full",
        ipv6));
  }
  auto lines = SplitLines(document);
  auto zones = FindTopLevelKey(lines, "zones");

  if (zones == std::string::npos) {
    Lines block = {"zones:", std::format("  {}:", zone)};
    if (!ipv6.empty()) {
      block.push_back(std::format("    ipv6: {}", ipv6));
    }
    block.push_back("");
    auto at = FirstTopLevelKeyLine(lines);
    if (at == std::string::npos) {
      if (!lines.empty() && !lines.back().empty()) {
        lines.push_back("");
      }
      lines.insert(lines.end(), block.begin(), block.end());
    } else {
      lines.insert(lines.begin() + static_cast<long>(at),
                   block.begin(), block.end());
    }
    return VerifyZone(Join(lines), zone, ipv6);
  }

  auto [begin, end] = BlockRange(lines, zones);
  auto entry = FindChildKey(lines, begin, end, zone);
  if (entry == std::string::npos) {
    std::size_t child_indent = 2;
    for (std::size_t i = begin; i < end; ++i) {
      if (IsBlankOrComment(lines[i])) continue;
      child_indent = Indent(lines[i]);
      break;
    }
    const std::string pad(child_indent, ' ');
    Lines block = {std::format("{}{}:", pad, zone)};
    if (!ipv6.empty()) {
      block.push_back(
          std::format("{}ipv6: {}", std::string(child_indent * 2, ' '),
                      ipv6));
    }
    lines.insert(lines.begin() + static_cast<long>(end), block.begin(),
                 block.end());
    return VerifyZone(Join(lines), zone, ipv6);
  }

  if (ipv6.empty()) {
    // The zone is already there and no stance was named. Saying so is
    // better than reporting a change that did not happen.
    return std::unexpected(std::format(
        "zone '{}' is already declared", zone));
  }
  SetEntryKey(&lines, entry, "ipv6", ipv6);
  return VerifyZone(Join(lines), zone, ipv6);
}

auto ClearZone(std::string_view document, const std::string& zone)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto before = Reparse(std::string(document));
  if (!before) return std::unexpected(before.error());
  if (before->FindZone(zone) == nullptr) {
    return std::unexpected(std::format(
        "zone '{}' is not declared in the system configuration",
        zone));
  }

  // Everything still pointing at the zone, named in one message. A
  // deletion that half-succeeded and then failed validation for a
  // reason about the *service* would send the operator looking in the
  // wrong file.
  std::vector<std::string> holders;
  for (const auto& i : before->interfaces) {
    if (i.zone == zone) {
      holders.push_back(std::format("interface {}", i.name));
    }
  }
  for (const auto& d : before->dhcp) {
    if (d.bind.zone == zone) holders.push_back("the DHCP server");
  }
  for (const auto& d : before->dns) {
    if (d.bind.zone == zone) holders.push_back("the DNS forwarder");
  }
  for (const auto& n : before->ntp) {
    if (n.bind.zone == zone) holders.push_back("the NTP server");
  }
  if (!holders.empty()) {
    std::string list;
    for (const auto& h : holders) {
      if (!list.empty()) list += ", ";
      list += h;
    }
    return std::unexpected(std::format(
        "zone '{}' still holds {} — move or remove them first",
        zone, list));
  }

  auto lines = SplitLines(document);
  auto zones = FindTopLevelKey(lines, "zones");
  if (zones == std::string::npos) {
    return std::unexpected(
        "the system configuration declares no zones");
  }
  auto [begin, end] = BlockRange(lines, zones);
  auto entry = FindChildKey(lines, begin, end, zone);
  if (entry == std::string::npos) {
    return std::unexpected(std::format(
        "zone '{}' is not declared in the system configuration",
        zone));
  }
  auto [body_begin, body_end] = BlockRange(lines, entry);
  lines.erase(lines.begin() + static_cast<long>(entry),
              lines.begin() + static_cast<long>(body_end));
  // An empty `zones:` key parses as null, which the model reads as no
  // zones — but it reads as an unfinished edit to a human, so the last
  // zone takes the key with it.
  if (before->zones.size() == 1) {
    lines.erase(lines.begin() + static_cast<long>(zones));
  }
  return VerifyZoneAbsent(Join(lines), zone);
}

auto SetInterfaceZone(std::string_view document,
                      const std::string& iface,
                      const std::string& zone,
                      const InterfaceSeed& seed)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  if (iface.empty()) return std::unexpected("no interface named");
  if (zone.empty()) return std::unexpected("no zone named");
  auto before = Reparse(std::string(document));
  if (!before) return std::unexpected(before.error());
  if (before->FindZone(zone) == nullptr) {
    std::string declared;
    for (const auto& z : before->zones) {
      if (!declared.empty()) declared += ", ";
      declared += z.name;
    }
    return std::unexpected(std::format(
        "zone '{}' is not declared{} — `set zone {}` first", zone,
        declared.empty() ? ""
                         : std::format(" (declared: {})", declared),
        zone));
  }

  // In an externally addressed document the host names its ports, so
  // a new one is declared by that name and nothing else. Seeding the
  // MAC here would bring back the failure external addressing removes:
  // a replacement instance has new MACs, and `show system` would call
  // every port on it absent.
  const bool by_name = before->addressing == Addressing::kExternal;
  auto lines = SplitLines(document);
  auto ifaces = FindTopLevelKey(lines, "interfaces");
  if (ifaces == std::string::npos) {
    if (seed.mac.empty() && !by_name) {
      return std::unexpected(std::format(
          "the system configuration declares no interfaces and "
          "'{}' has no hardware address to pin a name to",
          iface));
    }
    if (!lines.empty() && !lines.back().empty()) lines.push_back("");
    lines.push_back("interfaces:");
    lines.push_back(std::format("  {}:", iface));
    if (!by_name) {
      lines.push_back(std::format("    mac: \"{}\"", seed.mac));
    }
    lines.push_back(std::format("    zone: {}", zone));
    lines.push_back("");
    return VerifyInterfaceZone(Join(lines), iface, zone);
  }

  auto [begin, end] = BlockRange(lines, ifaces);
  auto entry = FindChildKey(lines, begin, end, iface);
  if (entry == std::string::npos) {
    if (seed.mac.empty() && !by_name) {
      return std::unexpected(std::format(
          "interface '{}' is not declared and has no hardware "
          "address to pin a name to — declare it in the system "
          "configuration first",
          iface));
    }
    std::size_t child_indent = 2;
    for (std::size_t i = begin; i < end; ++i) {
      if (IsBlankOrComment(lines[i])) continue;
      child_indent = Indent(lines[i]);
      break;
    }
    const std::string pad(child_indent, ' ');
    const std::string pad2(child_indent * 2, ' ');
    Lines block = {std::format("{}{}:", pad, iface)};
    if (!by_name) {
      block.push_back(std::format("{}mac: \"{}\"", pad2, seed.mac));
    }
    block.push_back(std::format("{}zone: {}", pad2, zone));
    lines.insert(lines.begin() + static_cast<long>(end), block.begin(),
                 block.end());
    return VerifyInterfaceZone(Join(lines), iface, zone);
  }

  SetEntryKey(&lines, entry, "zone", zone);
  return VerifyInterfaceZone(Join(lines), iface, zone);
}

namespace {

/// The `- host: <h>` entry for `host` under `logging.remote:`.
struct LogItem {
  bool found = false;
  std::size_t dash = 0;
  std::size_t end = 0;
};

auto FindLogItem(const Lines& lines, const std::string& host)
    -> LogItem {
  LogItem out;
  auto top = FindTopLevelKey(lines, "logging");
  if (top == std::string::npos) return out;
  auto [tb, te] = BlockRange(lines, top);
  auto rem = FindChildKey(lines, tb, te, "remote");
  if (rem == std::string::npos) return out;
  auto [begin, end] = BlockRange(lines, rem);
  std::size_t cur = std::string::npos;
  bool matched = false;
  for (std::size_t i = begin; i < end; ++i) {
    if (IsBlankOrComment(lines[i])) continue;
    const auto ind = Indent(lines[i]);
    if (lines[i][ind] == '-') {
      if (matched) {
        out.found = true;
        out.dash = cur;
        out.end = i;
        return out;
      }
      cur = i;
      matched = false;
    }
    const auto pos = lines[i].find("host:");
    if (pos != std::string::npos && cur != std::string::npos) {
      auto rest = lines[i].substr(pos + 5);
      while (!rest.empty() && rest.front() == ' ') rest.erase(0, 1);
      while (!rest.empty() &&
             (rest.back() == ' ' || rest.back() == '\r')) {
        rest.pop_back();
      }
      if (rest == host) matched = true;
    }
  }
  if (matched && cur != std::string::npos) {
    out.found = true;
    out.dash = cur;
    out.end = end;
  }
  return out;
}

}  // namespace

auto SetLogRetention(std::string_view document, const LogRetention& r)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto lines = SplitLines(document);
  Lines entry = {"  retention:"};
  const std::pair<const char*, int> values[] = {
      {"journal_mb", r.journal_mb}, {"journal_days", r.journal_days},
      {"file_mb", r.file_mb},       {"keep", r.keep},
      {"history_mb", r.history_mb}, {"snapshots", r.snapshots}};
  for (const auto& [key, v] : values) {
    if (v != 0) entry.push_back(std::format("    {}: {}", key, v));
  }
  const bool empty = entry.size() == 1;
  auto top = FindTopLevelKey(lines, "logging");
  if (top == std::string::npos) {
    if (!empty) {
      if (!lines.empty() && lines.back().empty()) lines.pop_back();
      lines.push_back("logging:");
      for (auto& l : entry) lines.push_back(std::move(l));
      lines.push_back("");
    }
  } else {
    auto [tb, te] = BlockRange(lines, top);
    if (const auto ret = FindChildKey(lines, tb, te, "retention");
        ret != std::string::npos) {
      auto [rb, re] = BlockRange(lines, ret);
      (void)rb;
      lines.erase(lines.begin() + static_cast<long>(ret),
                  lines.begin() + static_cast<long>(re));
      std::tie(tb, te) = BlockRange(lines, top);
    }
    if (!empty) {
      lines.insert(lines.begin() + static_cast<long>(te), entry.begin(),
                   entry.end());
    } else if (FindChildKey(lines, tb, te, "remote") == std::string::npos) {
      lines.erase(lines.begin() + static_cast<long>(top),
                  lines.begin() + static_cast<long>(te));
    }
  }
  auto text = Join(lines);
  auto parsed = Reparse(text);
  if (!parsed) return std::unexpected(parsed.error());
  auto vr = Validate(*parsed);
  if (vr.HasErrors()) {
    std::string why;
    for (const auto& e : vr.Errors()) {
      if (!why.empty()) why += "; ";
      why += e.Format();
    }
    return std::unexpected(why + " -- nothing was changed");
  }
  return text;
}

auto SetMetrics(std::string_view document, const MetricsConfig& m)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto lines = SplitLines(document);
  if (auto top = FindTopLevelKey(lines, "metrics");
      top != std::string::npos) {
    auto [tb, te] = BlockRange(lines, top);
    (void)tb;
    lines.erase(lines.begin() + static_cast<long>(top),
                lines.begin() + static_cast<long>(te));
  }
  if (!lines.empty() && lines.back().empty()) lines.pop_back();
  lines.push_back("metrics:");
  lines.push_back(std::format("  enabled: {}", m.enabled ? "on" : "off"));
  lines.push_back(std::format("  port: {}", m.port));
  if (!m.bind.empty()) lines.push_back(std::format("  bind: {}", m.bind));
  lines.push_back(std::format("  tls: {}", m.tls ? "on" : "off"));
  lines.push_back(std::format("  auth: {}", m.auth ? "on" : "off"));
  lines.push_back("");
  auto text = Join(lines);
  auto parsed = Reparse(text);
  if (!parsed) return std::unexpected(parsed.error());
  auto vr = Validate(*parsed);
  if (vr.HasErrors()) {
    std::string why;
    for (const auto& e : vr.Errors()) {
      if (!why.empty()) why += "; ";
      why += e.Format();
    }
    return std::unexpected(why + " -- nothing was changed");
  }
  return text;
}

auto SetLogRemote(std::string_view document, const std::string& host,
                  int port, const std::string& protocol)
    -> std::expected<std::string, std::string> {
  if (host.empty()) return std::unexpected("no host named");
  if (port < 1 || port > 65535) {
    return std::unexpected(
        std::format("port {} is out of range", port));
  }
  if (protocol != "udp" && protocol != "tcp") {
    return std::unexpected(std::format(
        "protocol '{}' is not udp or tcp", protocol));
  }
  LogTarget t;
  t.host = host;
  t.port = port;
  t.protocol = protocol;
  return SetLogRemote(document, t);
}

auto SetLogRemote(std::string_view document, const LogTarget& t)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  const auto& host = t.host;
  if (host.empty()) return std::unexpected("no host named");
  if (t.port < 1 || t.port > 65535) {
    return std::unexpected(
        std::format("port {} is out of range", t.port));
  }
  auto lines = SplitLines(document);
  // Keyed on host, so re-stating a collector changes it rather than
  // adding a second copy that would double every line.
  auto existing = FindLogItem(lines, host);
  if (existing.found) {
    lines.erase(lines.begin() + static_cast<long>(existing.dash),
                lines.begin() + static_cast<long>(existing.end));
  }
  Lines entry = {
      std::format("    - host: {}", host),
      std::format("      port: {}", t.port),
      std::format("      protocol: {}", t.protocol),
  };
  if (t.format != "legacy") {
    entry.push_back(std::format("      format: {}", t.format));
  }
  if (!t.streams.empty()) {
    std::string list;
    for (const auto& st : t.streams) list += (list.empty() ? "" : ", ") + st;
    entry.push_back(std::format("      streams: [{}]", list));
  }
  if (!t.ca.empty()) entry.push_back(std::format("      ca: {}", t.ca));
  if (!t.server_name.empty()) {
    entry.push_back(std::format("      server_name: {}", t.server_name));
  }
  if (t.rate != 0) entry.push_back(std::format("      rate: {}", t.rate));

  auto top = FindTopLevelKey(lines, "logging");
  if (top == std::string::npos) {
    if (!lines.empty() && lines.back().empty()) lines.pop_back();
    lines.push_back("logging:");
    lines.push_back("  remote:");
    for (auto& l : entry) lines.push_back(std::move(l));
    lines.push_back("");
  } else {
    auto [tb, te] = BlockRange(lines, top);
    auto rem = FindChildKey(lines, tb, te, "remote");
    if (rem == std::string::npos) {
      lines.insert(lines.begin() + static_cast<long>(te), "  remote:");
      lines.insert(lines.begin() + static_cast<long>(te) + 1,
                   entry.begin(), entry.end());
    } else {
      auto [rb, re] = BlockRange(lines, rem);
      (void)rb;
      lines.insert(lines.begin() + static_cast<long>(re), entry.begin(),
                   entry.end());
    }
  }
  auto text = Join(lines);
  auto parsed = Reparse(text);
  if (!parsed) return std::unexpected(parsed.error());
  auto vr = Validate(*parsed);
  if (vr.HasErrors()) {
    std::string why;
    for (const auto& e : vr.Errors()) {
      if (!why.empty()) why += "; ";
      why += e.Format();
    }
    return std::unexpected(why + " -- nothing was changed");
  }
  return text;
}

auto ClearLogRemote(std::string_view document,
                    const std::string& host)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto lines = SplitLines(document);
  auto item = FindLogItem(lines, host);
  if (!item.found) {
    return std::unexpected(std::format(
        "no log target '{}' is configured", host));
  }
  lines.erase(lines.begin() + static_cast<long>(item.dash),
              lines.begin() + static_cast<long>(item.end));
  // Take the empty scaffolding with the last collector. `logging:`
  // with nothing under it says the box forwards somewhere, and it
  // does not.
  auto top = FindTopLevelKey(lines, "logging");
  if (top != std::string::npos) {
    auto [tb, te] = BlockRange(lines, top);
    bool any = false;
    for (std::size_t i = tb; i < te; ++i) {
      if (IsBlankOrComment(lines[i])) continue;
      const auto ind = Indent(lines[i]);
      if (lines[i][ind] == '-') any = true;
    }
    if (!any) {
      // `logging.retention` is not a collector: only `remote:` goes.
      const auto ret = FindChildKey(lines, tb, te, "retention");
      if (ret == std::string::npos) {
        lines.erase(lines.begin() + static_cast<long>(top),
                    lines.begin() + static_cast<long>(te));
      } else if (const auto rem = FindChildKey(lines, tb, te, "remote");
                 rem != std::string::npos) {
        auto [rb, re] = BlockRange(lines, rem);
        (void)rb;
        lines.erase(lines.begin() + static_cast<long>(rem),
                    lines.begin() + static_cast<long>(re));
      }
    }
  }
  return Join(lines);
}

auto ClearVlan(std::string_view document, const std::string& iface)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto before = Reparse(std::string(document));
  if (!before) return std::unexpected(before.error());
  const Interface* found = nullptr;
  std::string vlans;
  for (const auto& i : before->interfaces) {
    if (i.name == iface) found = &i;
    if (i.vlan != 0) vlans += (vlans.empty() ? "" : ", ") + i.name;
  }
  if (found == nullptr) {
    return std::unexpected(std::format(
        "'{}' is not declared in the system configuration{}. Nothing "
        "was changed",
        iface,
        vlans.empty() ? std::string(", which declares no VLAN")
                      : " (its VLANs are " + vlans + ")"));
  }
  if (found->vlan == 0) {
    return std::unexpected(std::format(
        "'{}' is a port, not a VLAN sub-interface, and this verb "
        "removes VLANs only. Nothing was changed. To take the port out "
        "of use: `no interface zone {}` and `no address {}`",
        iface, iface, iface));
  }
  auto lines = SplitLines(document);
  auto ifaces = FindTopLevelKey(lines, "interfaces");
  if (ifaces == std::string::npos) {
    return std::unexpected(
        "the system configuration declares no interfaces");
  }
  auto [begin, end] = BlockRange(lines, ifaces);
  auto entry = FindChildKey(lines, begin, end, iface);
  if (entry == std::string::npos) {
    return std::unexpected(std::format(
        "'{}' is declared in a form this verb cannot edit; change the "
        "file and `apply system confirmed`",
        iface));
  }
  auto [body_begin, body_end] = BlockRange(lines, entry);
  (void)body_begin;
  // The comment directly above the entry is about the entry.
  std::size_t first = entry;
  while (first > begin) {
    const auto& above = lines[first - 1];
    const auto n = Indent(above);
    if (n >= above.size() || above[n] != '#') break;
    --first;
  }
  lines.erase(lines.begin() + static_cast<long>(first),
              lines.begin() + static_cast<long>(body_end));
  auto text = Join(lines);
  auto after = Reparse(text);
  if (!after) return std::unexpected(after.error());
  return text;
}

auto SetVlan(std::string_view document, const std::string& iface,
             const std::string& parent, int vid)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  if (iface.empty()) return std::unexpected("no interface named");
  if (parent.empty()) return std::unexpected("no parent named");
  if (vid < 1 || vid > 4094) {
    return std::unexpected(std::format(
        "vlan {} is out of range; 802.1Q IDs run 1..4094", vid));
  }
  auto before = Reparse(std::string(document));
  if (!before) return std::unexpected(before.error());
  // The parent has to exist first. Creating it here would mean
  // inventing a port with no hardware identity, which is the one
  // thing the interface model refuses to do.
  const Interface* p = nullptr;
  for (const auto& i : before->interfaces) {
    if (i.name == parent) p = &i;
  }
  if (p == nullptr) {
    return std::unexpected(std::format(
        "'{}' is not a declared interface — declare the physical "
        "port before hanging a VLAN off it", parent));
  }
  if (p->vlan != 0) {
    return std::unexpected(std::format(
        "'{}' is itself a VLAN; stacked tags are not supported",
        parent));
  }
  for (const auto& i : before->interfaces) {
    if (i.name != iface && i.parent == parent && i.vlan == vid) {
      return std::unexpected(std::format(
          "vlan {} on '{}' is already '{}'", vid, parent, i.name));
    }
  }

  auto lines = SplitLines(document);
  auto ifaces = FindTopLevelKey(lines, "interfaces");
  if (ifaces == std::string::npos) {
    return std::unexpected(
        "the system configuration declares no interfaces");
  }
  auto [begin, end] = BlockRange(lines, ifaces);
  auto entry = FindChildKey(lines, begin, end, iface);
  if (entry == std::string::npos) {
    std::size_t child_indent = 2;
    for (std::size_t i = begin; i < end; ++i) {
      if (IsBlankOrComment(lines[i])) continue;
      child_indent = Indent(lines[i]);
      break;
    }
    const std::string pad(child_indent, ' ');
    const std::string pad2(child_indent * 2, ' ');
    Lines block = {
        std::format("{}{}:", pad, iface),
        std::format("{}vlan: {}", pad2, vid),
        std::format("{}parent: {}", pad2, parent),
    };
    lines.insert(lines.begin() + static_cast<long>(end), block.begin(),
                 block.end());
    return Join(lines);
  }
  SetEntryKey(&lines, entry, "vlan", std::to_string(vid));
  SetEntryKey(&lines, entry, "parent", parent);
  return Join(lines);
}

namespace {

/// Find the `services.<kind>:` sequence, opening the sections when
/// they are not there. Returns the half-open line range of the
/// sequence body and the column its items sit at.
struct ServiceSequence {
  std::size_t begin = 0;
  std::size_t end = 0;
  std::size_t item_indent = 4;
};

/// Whatever sits after `key:` on the same line, comment stripped.
///
/// Empty for a header that opens a block. `{}`/`[]` for a key written
/// as an empty flow collection, which is the case that mattered.
auto InlineValue(const std::string& line) -> std::string {
  auto colon = line.find(':');
  if (colon == std::string::npos) return {};
  std::string rest = line.substr(colon + 1);
  // A `#` that starts a comment is preceded by whitespace or begins
  // the remainder; one inside a value is not. Good enough here, where
  // the values are `{}`, `[]` or nothing.
  for (std::size_t i = 0; i < rest.size(); ++i) {
    if (rest[i] != '#') continue;
    if (i == 0 || rest[i - 1] == ' ' || rest[i - 1] == '\t') {
      rest = rest.substr(0, i);
      break;
    }
  }
  auto first = rest.find_first_not_of(" \t\r");
  if (first == std::string::npos) return {};
  auto last = rest.find_last_not_of(" \t\r");
  return rest.substr(first, last - first + 1);
}

auto OpenServiceSequence(Lines* lines, const std::string& kind)
    -> std::expected<ServiceSequence, std::string> {
  auto services = FindTopLevelKey(*lines, "services");
  if (services == std::string::npos) {
    if (!lines->empty() && !lines->back().empty()) {
      lines->push_back("");
    }
    services = lines->size();
    lines->push_back("services:");
    lines->push_back(std::format("  {}:", kind));
    return ServiceSequence{lines->size(), lines->size(), 4};
  }
  // `services: {}` is what firstboot writes on every box it
  // provisions, and it is an empty FLOW mapping rather than a header
  // over a block. Appending `  dhcp:` under it produces a file that
  // is not YAML, so every service verb was refused on every factory
  // box with `the edit would not parse ... end of map not found` —
  // the guard working, and a message naming neither the cause nor
  // anything to do about it. An EMPTY collection says exactly what an
  // empty block says, so the marker is replaced and the comments
  // above it, which are the reason the file is readable, stay put.
  //
  // Only `{}`, and not `[]`: an empty flow SEQUENCE is a different
  // document, one the model refuses as SC102 ("services must be a map
  // of service kind -> list") before any edit is attempted. Handling
  // it here would be unreachable code that reads as cover.
  const std::string inline_value = InlineValue((*lines)[services]);
  if (inline_value == "{}") {
    auto colon = (*lines)[services].find(':');
    (*lines)[services] = (*lines)[services].substr(0, colon + 1);
  } else if (!inline_value.empty()) {
    // A non-empty inline collection is a document this editor would
    // have to guess at, and guessing produces the same unparseable
    // file with a different cause. Refuse, and name the shape.
    return std::unexpected(std::format(
        "`services:` is written inline ({}), and these commands edit "
        "the file a line at a time. Rewrite it with one key per line "
        "— `services:` on its own, each service indented under it — "
        "and run this again.",
        inline_value));
  }
  auto [sbegin, send] = BlockRange(*lines, services);
  auto key = FindChildKey(*lines, sbegin, send, kind);
  if (key == std::string::npos) {
    std::size_t child_indent = 2;
    for (std::size_t i = sbegin; i < send; ++i) {
      if (IsBlankOrComment((*lines)[i])) continue;
      child_indent = Indent((*lines)[i]);
      break;
    }
    lines->insert(lines->begin() + static_cast<long>(send),
                  std::format("{}{}:", std::string(child_indent, ' '),
                              kind));
    return ServiceSequence{send + 1, send + 1, child_indent + 2};
  }
  auto [kbegin, kend] =
      KeyBlockRange(*lines, key, Indent((*lines)[key]), send);
  auto items = SequenceItems(*lines, kbegin, kend);
  std::size_t item_indent =
      items.empty() ? Indent((*lines)[key]) + 2
                    : items.front().dash_indent;
  return ServiceSequence{kbegin, kend, item_indent};
}

/// The item of a `services.<kind>` sequence whose `zone:` is `zone`.
auto FindServiceItem(const Lines& lines, const ServiceSequence& seq,
                     const std::string& zone)
    -> std::optional<ItemRange> {
  for (const auto& it : SequenceItems(lines, seq.begin, seq.end)) {
    auto zl = ItemKeyLine(lines, it, "zone");
    if (zl == std::string::npos) continue;
    if (ValueAfterColon(lines[zl]) == zone) return it;
  }
  return std::nullopt;
}

/// The zone must be declared before a service can bind to it. Saying
/// so here is better than letting `Validate` say it about the service
/// the operator has just been told was created.
auto RequireDeclaredZone(std::string_view document,
                         const std::string& zone)
    -> std::expected<SystemConfig, std::string> {
  auto parsed = Reparse(std::string(document));
  if (!parsed) return std::unexpected(parsed.error());
  if (parsed->FindZone(zone) == nullptr) {
    std::string declared;
    for (const auto& z : parsed->zones) {
      if (!declared.empty()) declared += ", ";
      declared += z.name;
    }
    return std::unexpected(std::format(
        "zone '{}' is not declared{} — a service binds to a zone, so "
        "the zone comes first",
        zone,
        declared.empty() ? ""
                         : std::format(" (declared: {})", declared)));
  }
  return *parsed;
}

/// Remove the service item at `item`, and the `<kind>:` key with it
/// when it was the last one.
///
/// An empty `dhcp:` key parses as null, which the model reads as
/// "services.dhcp must be a list" — the removal would be refused by
/// its own verification, and the operator would be told their config
/// is malformed by the command that malformed it. `services:` goes
/// the same way when nothing is left under it.
auto EraseServiceItem(Lines* lines, const std::string& kind,
                      const ItemRange& item) -> void {
  lines->erase(lines->begin() + static_cast<long>(item.begin),
               lines->begin() + static_cast<long>(item.end));
  auto services = FindTopLevelKey(*lines, "services");
  if (services == std::string::npos) return;
  auto [sbegin, send] = BlockRange(*lines, services);
  auto key = FindChildKey(*lines, sbegin, send, kind);
  if (key == std::string::npos) return;
  auto [kbegin, kend] =
      KeyBlockRange(*lines, key, Indent((*lines)[key]), send);
  if (!SequenceItems(*lines, kbegin, kend).empty()) return;
  lines->erase(lines->begin() + static_cast<long>(key));
  // ...and the section itself, if that was the only service.
  services = FindTopLevelKey(*lines, "services");
  if (services == std::string::npos) return;
  auto [b, e] = BlockRange(*lines, services);
  for (std::size_t i = b; i < e; ++i) {
    if (!IsBlankOrComment((*lines)[i])) return;
  }
  lines->erase(lines->begin() + static_cast<long>(services));
}

}  // namespace

auto SetDhcpServer(std::string_view document, const std::string& zone,
                   const std::string& range_start,
                   const std::string& range_end,
                   const std::string& lease)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  return SetDhcpRanges(document, zone,
                       {std::format("{}-{}", range_start, range_end)},
                       lease);
}

namespace {

/// The `services.dhcp` item bound to `zone`, or why there is none.
auto FindDhcpItem(const Lines& lines, const std::string& zone)
    -> std::expected<ItemRange, std::string> {
  auto seq = FindDhcpSequence(lines);
  if (!seq) return std::unexpected(seq.error());
  ServiceSequence s{seq->begin, seq->end, 4};
  auto item = FindServiceItem(lines, s, zone);
  if (!item) {
    return std::unexpected(std::format(
        "no DHCP server is bound to zone '{}'; `set dhcp {} "
        "<range>` first", zone, zone));
  }
  return *item;
}

/// Where a new key of an item goes: after its last line that says
/// something, so it lands inside the item and not behind the blank
/// line or the comment that introduces what follows it.
auto ItemInsertPoint(const Lines& lines, const ItemRange& item)
    -> std::size_t {
  auto at = item.end;
  while (at > item.begin + 1 && IsBlankOrComment(lines[at - 1])) --at;
  return at;
}

/// Set `key: text` in a sequence item, replacing the key where it is
/// and adding it at the end of the item where it is not. An empty
/// `text` removes the key. A block nested under the key (a list
/// written one entry per line) goes with the line it belonged to.
auto PutItemKey(Lines* lines, const ItemRange& item,
                const std::string& key, const std::string& text)
    -> std::expected<void, std::string> {
  const auto key_indent = item.dash_indent + 2;
  const std::string pad(key_indent, ' ');
  auto at = ItemKeyLine(*lines, item, key);
  if (at == std::string::npos) {
    if (text.empty()) return {};
    lines->insert(lines->begin() +
                      static_cast<long>(ItemInsertPoint(*lines, item)),
                  std::format("{}{}: {}", pad, key, text));
    return {};
  }
  auto [bbegin, bend] = KeyBlockRange(*lines, at, key_indent, item.end);
  // Only what is nested under the key, never a sibling: the range is
  // empty for a key whose value is on its own line.
  while (bend > bbegin && IsBlankOrComment((*lines)[bend - 1])) --bend;
  lines->erase(lines->begin() + static_cast<long>(bbegin),
               lines->begin() + static_cast<long>(bend));
  if (at == item.begin) {
    // The key shares the `- ` line: the dash stays.
    if (text.empty()) {
      return std::unexpected(std::format(
          "'{}' is the first key of its entry and cannot be taken "
          "out from here: move another key above it in the file",
          key));
    }
    (*lines)[at] = std::format("{}- {}: {}",
                               std::string(item.dash_indent, ' '), key,
                               text);
    return {};
  }
  if (text.empty()) {
    lines->erase(lines->begin() + static_cast<long>(at));
  } else {
    (*lines)[at] = std::format("{}{}: {}", pad, key, text);
  }
  return {};
}

auto FlowList(const std::vector<std::string>& values) -> std::string {
  std::string list;
  for (const auto& v : values) {
    if (!list.empty()) list += ", ";
    list += v;
  }
  return "[" + list + "]";
}

auto SameRanges(const std::vector<DhcpRange>& a,
                const std::vector<DhcpRange>& b) -> bool {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (a[i].start != b[i].start || a[i].end != b[i].end ||
        a[i].prefix != b[i].prefix) {
      return false;
    }
  }
  return true;
}

const char kDidNotTake[] =
    "the edit did not take — nothing was changed";

}  // namespace

auto SetDhcpRanges(std::string_view document, const std::string& zone,
                   const std::vector<std::string>& ranges,
                   const std::string& lease)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto model = RequireDeclaredZone(document, zone);
  if (!model) return std::unexpected(model.error());
  if (ranges.empty()) {
    return std::unexpected(std::string(
        "a DHCP server needs a range to hand addresses out of: "
        "<first>-<last> or a prefix"));
  }
  std::vector<DhcpRange> want;
  std::string text;
  for (const auto& r : ranges) {
    auto one = ParseDhcpRange(r);
    if (!one) return std::unexpected(one.error());
    if (!text.empty()) text += ", ";
    text += one->Written();
    want.push_back(std::move(*one));
  }
  if (!lease.empty() && !ParseSeconds(lease)) {
    return std::unexpected(std::format(
        "'{}' is not a lease time: 600s, 30m, 12h or 2d", lease));
  }

  auto lines = SplitLines(document);
  auto opened = OpenServiceSequence(&lines, "dhcp");
  if (!opened) return std::unexpected(opened.error());
  const auto& seq = *opened;
  auto existing = FindServiceItem(lines, seq, zone);
  if (existing) {
    // The lease first: it may add a line, and the range's line is
    // found again after it rather than remembered across it.
    if (!lease.empty()) {
      if (auto r = PutItemKey(&lines, *existing, "lease", lease); !r) {
        return std::unexpected(r.error());
      }
      existing = FindServiceItem(
          lines, *OpenServiceSequence(&lines, "dhcp"), zone);
    }
    if (auto r = PutItemKey(&lines, *existing, "range", text); !r) {
      return std::unexpected(r.error());
    }
  } else {
    const std::string pad(seq.item_indent, ' ');
    Lines block = {
        std::format("{}- zone: {}", pad, zone),
        std::format("{}  range: {}", pad, text),
    };
    if (!lease.empty()) {
      block.push_back(std::format("{}  lease: {}", pad, lease));
    }
    lines.insert(lines.begin() + static_cast<long>(seq.end),
                 block.begin(), block.end());
  }

  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  const auto* d = parsed->FindDhcp(zone);
  if (d == nullptr || !SameRanges(d->Ranges(), want)) {
    return std::unexpected(std::string(kDidNotTake));
  }
  if (!lease.empty() && d->lease_seconds != *ParseSeconds(lease)) {
    return std::unexpected(std::string(kDidNotTake));
  }
  return out;
}

auto SetDhcpKey(std::string_view document, const std::string& zone,
                DhcpKey key, const std::vector<std::string>& values)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto lines = SplitLines(document);
  auto item = FindDhcpItem(lines, zone);
  if (!item) return std::unexpected(item.error());

  auto one = [&values](const char* what)
      -> std::expected<std::string, std::string> {
    if (values.size() > 1) {
      return std::unexpected(std::format("{} is one value", what));
    }
    return values.empty() ? std::string() : values.front();
  };
  auto all = [&values](bool (*good)(const std::string&),
                       const char* what)
      -> std::expected<void, std::string> {
    for (const auto& v : values) {
      if (!good(v)) {
        return std::unexpected(
            std::format("'{}' is not {}", v, what));
      }
    }
    return {};
  };
  const auto ipv4 = [](const std::string& v) {
    return ParseIpv4(v).has_value();
  };

  std::string name;
  std::string text;
  switch (key) {
    case DhcpKey::kDnsServers:
    case DhcpKey::kNtpServers: {
      name = key == DhcpKey::kDnsServers ? "dns_servers" : "ntp_servers";
      if (auto r = all(ipv4, "an IPv4 address"); !r) {
        return std::unexpected(r.error());
      }
      if (!values.empty()) text = FlowList(values);
      break;
    }
    case DhcpKey::kSearch: {
      name = "search";
      if (auto r = all(IsDomainName, "a domain name"); !r) {
        return std::unexpected(r.error());
      }
      if (!values.empty()) text = FlowList(values);
      break;
    }
    case DhcpKey::kGateway: {
      name = "gateway";
      auto v = one("the gateway");
      if (!v) return std::unexpected(v.error());
      if (!v->empty() && !ParseIpv4(*v)) {
        return std::unexpected(
            std::format("'{}' is not an IPv4 address", *v));
      }
      text = *v;
      break;
    }
    case DhcpKey::kDomain: {
      name = "domain";
      auto v = one("the domain");
      if (!v) return std::unexpected(v.error());
      if (!v->empty() && !IsDomainName(*v)) {
        return std::unexpected(
            std::format("'{}' is not a domain name", *v));
      }
      text = *v;
      break;
    }
    case DhcpKey::kLease: {
      name = "lease";
      auto v = one("the lease time");
      if (!v) return std::unexpected(v.error());
      if (!v->empty() && !ParseSeconds(*v)) {
        return std::unexpected(std::format(
            "'{}' is not a lease time: 600s, 30m, 12h or 2d", *v));
      }
      text = *v;
      break;
    }
    case DhcpKey::kStaticOnly: {
      name = "static_only";
      auto v = one("static-only");
      if (!v) return std::unexpected(v.error());
      if (*v == "on" || *v == "true") {
        text = "true";
      } else if (!v->empty() && *v != "off" && *v != "false") {
        return std::unexpected(
            std::format("'{}' is neither on nor off", *v));
      }
      break;
    }
  }
  if (auto r = PutItemKey(&lines, *item, name, text); !r) {
    return std::unexpected(r.error());
  }

  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  const auto* d = parsed->FindDhcp(zone);
  if (d == nullptr) return std::unexpected(std::string(kDidNotTake));
  bool took = false;
  switch (key) {
    case DhcpKey::kDnsServers:
      took = d->dns_servers == values;
      break;
    case DhcpKey::kNtpServers:
      took = d->ntp_servers == values;
      break;
    case DhcpKey::kSearch:
      took = d->search == values;
      break;
    case DhcpKey::kGateway:
      took = d->gateway == text;
      break;
    case DhcpKey::kDomain:
      took = d->domain == text;
      break;
    case DhcpKey::kLease:
      took = text.empty() ? d->lease_seconds == DhcpServer{}.lease_seconds
                          : d->lease_seconds == *ParseSeconds(text);
      break;
    case DhcpKey::kStaticOnly:
      took = d->static_only == (text == "true");
      break;
  }
  if (!took) return std::unexpected(std::string(kDidNotTake));
  return out;
}

auto SetDhcpOption(std::string_view document, const std::string& zone,
                   int code, const std::string& value)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  if (code < 1 || code > 254) {
    return std::unexpected(std::format(
        "{} is not a DHCP option number (1 to 254)", code));
  }
  if (!IsDhcpOptionValue(value)) {
    return std::unexpected(std::string(
        "an option's value is printable ASCII without \", \\ and #; "
        "bytes are written as hex, 01:02:03"));
  }
  auto lines = SplitLines(document);
  auto item = FindDhcpItem(lines, zone);
  if (!item) return std::unexpected(item.error());
  const auto key_indent = item->dash_indent + 2;
  const std::string pad(key_indent, ' ');
  const auto entry = [&](std::size_t indent) {
    return std::format("{}{}: \"{}\"", std::string(indent, ' '), code,
                       value);
  };

  auto ol = ItemKeyLine(lines, *item, "options");
  if (ol != std::string::npos && InlineValue(lines[ol]) == "{}") {
    lines[ol] = std::format("{}options:", pad);
  } else if (ol != std::string::npos && !InlineValue(lines[ol]).empty()) {
    return std::unexpected(std::string(
        "options: is written on one line in the file; write it one "
        "option per line and this can change it"));
  }
  if (ol == std::string::npos) {
    Lines block = {std::format("{}options:", pad),
                   entry(key_indent + 2)};
    lines.insert(lines.begin() +
                     static_cast<long>(ItemInsertPoint(lines, *item)),
                 block.begin(), block.end());
  } else {
    auto [bbegin, bend] =
        KeyBlockRange(lines, ol, key_indent, item->end);
    std::size_t indent = key_indent + 2;
    bool replaced = false;
    bool first = true;
    for (std::size_t i = bbegin; i < bend; ++i) {
      if (IsBlankOrComment(lines[i])) continue;
      if (first) indent = Indent(lines[i]);
      first = false;
      if (OptionCodeOf(lines[i]) != code) continue;
      lines[i] = entry(Indent(lines[i]));
      replaced = true;
      break;
    }
    if (!replaced) {
      lines.insert(lines.begin() + static_cast<long>(bend),
                   entry(indent));
    }
  }

  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  const auto* d = parsed->FindDhcp(zone);
  if (d != nullptr) {
    for (const auto& o : d->options) {
      if (o.code == code && o.value == value) return out;
    }
  }
  return std::unexpected(std::string(kDidNotTake));
}

auto ClearDhcpOption(std::string_view document, const std::string& zone,
                     int code)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto lines = SplitLines(document);
  auto item = FindDhcpItem(lines, zone);
  if (!item) return std::unexpected(item.error());
  const auto key_indent = item->dash_indent + 2;
  auto ol = ItemKeyLine(lines, *item, "options");
  bool erased = false;
  if (ol != std::string::npos) {
    auto [bbegin, bend] =
        KeyBlockRange(lines, ol, key_indent, item->end);
    std::size_t left = 0;
    for (std::size_t i = bbegin; i < bend; ++i) {
      if (IsBlankOrComment(lines[i])) continue;
      if (!erased && OptionCodeOf(lines[i]) == code) {
        lines.erase(lines.begin() + static_cast<long>(i));
        erased = true;
        --i;
        --bend;
        continue;
      }
      ++left;
    }
    // An `options:` with nothing under it is a null, which the model
    // refuses: the key goes with its last entry.
    if (erased && left == 0) {
      lines.erase(lines.begin() + static_cast<long>(ol),
                  lines.begin() + static_cast<long>(bend));
    }
  }
  if (!erased) {
    return std::unexpected(std::format(
        "the DHCP server on zone '{}' sets no option {}", zone, code));
  }
  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  const auto* d = parsed->FindDhcp(zone);
  if (d != nullptr) {
    for (const auto& o : d->options) {
      if (o.code == code) return std::unexpected(std::string(kDidNotTake));
    }
  }
  return out;
}

auto ClearDhcpServer(std::string_view document,
                     const std::string& zone)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto lines = SplitLines(document);
  auto seq = FindDhcpSequence(lines);
  if (!seq) return std::unexpected(seq.error());
  ServiceSequence s{seq->begin, seq->end, 4};
  auto item = FindServiceItem(lines, s, zone);
  if (!item) {
    return std::unexpected(std::format(
        "no DHCP server is bound to zone '{}'", zone));
  }
  EraseServiceItem(&lines, "dhcp", *item);
  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  for (const auto& d : parsed->dhcp) {
    if (d.bind.zone == zone) {
      return std::unexpected(
          "the DHCP server is still there — nothing was changed");
    }
  }
  return out;
}

auto SetDnsForwarder(std::string_view document,
                     const std::string& zone,
                     const std::vector<std::string>& upstreams)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto model = RequireDeclaredZone(document, zone);
  if (!model) return std::unexpected(model.error());

  std::string list;
  for (const auto& u : upstreams) {
    if (!list.empty()) list += ", ";
    list += u;
  }
  const std::string upstream_line = std::format("[{}]", list);

  auto lines = SplitLines(document);
  auto opened = OpenServiceSequence(&lines, "dns");
  if (!opened) return std::unexpected(opened.error());
  const auto& seq = *opened;
  auto existing = FindServiceItem(lines, seq, zone);
  if (existing) {
    if (upstreams.empty()) {
      return std::unexpected(std::format(
          "zone '{}' already has a DNS forwarder; naming no upstream "
          "would not change it",
          zone));
    }
    const std::string pad(existing->dash_indent + 2, ' ');
    auto ul = ItemKeyLine(lines, *existing, "upstream");
    if (ul != std::string::npos) {
      lines[ul] = std::format("{}upstream: {}", pad, upstream_line);
    } else {
      lines.insert(lines.begin() + static_cast<long>(existing->end),
                   std::format("{}upstream: {}", pad, upstream_line));
    }
  } else {
    const std::string pad(seq.item_indent, ' ');
    Lines block = {std::format("{}- zone: {}", pad, zone)};
    if (!upstreams.empty()) {
      block.push_back(
          std::format("{}  upstream: {}", pad, upstream_line));
    }
    lines.insert(lines.begin() + static_cast<long>(seq.end),
                 block.begin(), block.end());
  }

  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  for (const auto& d : parsed->dns) {
    if (d.bind.zone != zone) continue;
    if (d.upstreams == upstreams) return out;
    return std::unexpected(
        "the edit did not take — nothing was changed");
  }
  return std::unexpected(
      "the edit did not take — nothing was changed");
}

namespace {

// A name as two records of it are compared: without regard to case.
auto LowerName(std::string s) -> std::string {
  for (auto& c : s) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return s;
}

auto IsIpv6Literal(const std::string& s) -> bool {
  return ParseCidr6(s + "/128").has_value();
}

// The `services.dns_hosts` items that are records of `name`.
auto DnsHostItems(const Lines& lines, const ServiceSequence& seq,
                  const std::string& name) -> std::vector<ItemRange> {
  std::vector<ItemRange> out;
  for (const auto& it : SequenceItems(lines, seq.begin, seq.end)) {
    const auto nl = ItemKeyLine(lines, it, "name");
    if (nl == std::string::npos) continue;
    if (LowerName(ValueAfterColon(lines[nl])) == LowerName(name)) {
      out.push_back(it);
    }
  }
  return out;
}

}  // namespace

auto SetDnsHost(std::string_view document, const std::string& name,
                const std::string& address)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  if (!IsDomainName(name)) {
    return std::unexpected(std::format(
        "'{}' is not a name: labels of letters, digits and `-`, joined "
        "by dots, like nas.lab.example",
        name));
  }
  const bool v4 = ParseIpv4(address).has_value();
  if (!v4 && !IsIpv6Literal(address)) {
    return std::unexpected(std::format(
        "'{}' is not an IPv4 or IPv6 address: a host record is a name "
        "and the address it resolves to",
        address));
  }
  auto lines = SplitLines(document);
  auto opened = OpenServiceSequence(&lines, "dns_hosts");
  if (!opened) return std::unexpected(opened.error());
  const auto& seq = *opened;
  // The record of this name in this family, if it has one.
  std::optional<ItemRange> same;
  for (const auto& it : DnsHostItems(lines, seq, name)) {
    const auto al = ItemKeyLine(lines, it, "address");
    if (al == std::string::npos) continue;
    const auto had = ValueAfterColon(lines[al]);
    if (had == address) {
      return std::unexpected(std::format(
          "{} already resolves to {}; nothing was changed", name,
          address));
    }
    if (ParseIpv4(had).has_value() == v4) same = it;
  }
  if (same) {
    const auto al = ItemKeyLine(lines, *same, "address");
    lines[al] = std::format("{}address: {}",
                            std::string(same->dash_indent + 2, ' '),
                            address);
  } else {
    const std::string pad(seq.item_indent, ' ');
    const Lines block = {std::format("{}- name: {}", pad, name),
                         std::format("{}  address: {}", pad, address)};
    lines.insert(lines.begin() + static_cast<long>(seq.end),
                 block.begin(), block.end());
  }
  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  for (const auto& h : parsed->dns_hosts) {
    if (LowerName(h.name) == LowerName(name) && h.address == address) {
      return out;
    }
  }
  return std::unexpected("the edit did not take: nothing was changed");
}

auto ClearDnsHost(std::string_view document, const std::string& name)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto lines = SplitLines(document);
  const auto none = std::format("no host record names '{}'", name);
  auto services = FindTopLevelKey(lines, "services");
  if (services == std::string::npos) return std::unexpected(none);
  // One at a time, from the top: removing an item moves the others.
  bool removed = false;
  while (true) {
    services = FindTopLevelKey(lines, "services");
    if (services == std::string::npos) break;
    auto [sbegin, send] = BlockRange(lines, services);
    const auto key = FindChildKey(lines, sbegin, send, "dns_hosts");
    if (key == std::string::npos) break;
    auto [kbegin, kend] =
        KeyBlockRange(lines, key, Indent(lines[key]), send);
    const auto items =
        DnsHostItems(lines, ServiceSequence{kbegin, kend, 4}, name);
    if (items.empty()) break;
    EraseServiceItem(&lines, "dns_hosts", items.front());
    removed = true;
  }
  if (!removed) return std::unexpected(none);
  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  for (const auto& h : parsed->dns_hosts) {
    if (LowerName(h.name) == LowerName(name)) {
      return std::unexpected(
          "the host record is still there: nothing was changed");
    }
  }
  return out;
}

auto SetDhcpDnsServers(std::string_view document,
                       const std::string& zone,
                       const std::vector<std::string>& servers)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  return SetDhcpKey(document, zone, DhcpKey::kDnsServers, servers);
}

auto SetHostname(std::string_view document, const std::string& name)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  if (name.empty()) {
    return std::unexpected("a hostname cannot be empty");
  }
  auto lines = SplitLines(document);
  auto existing = FindTopLevelKey(lines, "hostname");
  if (existing != std::string::npos) {
    lines[existing] = std::format("hostname: {}", name);
  } else {
    // First line, above the network. The box's identity reads before
    // its wiring, and an operator opening the file should see what
    // machine it belongs to before anything else.
    lines.insert(lines.begin(), std::format("hostname: {}", name));
    lines.insert(lines.begin() + 1, "");
  }
  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  if (parsed->hostname != name) {
    return std::unexpected(
        "the edit did not take — nothing was changed");
  }
  return out;
}

namespace {

/// Drop a top-level scalar key, and the blank line it left behind.
auto DropTopLevelKey(std::string_view document, const char* key,
                     const char* absent)
    -> std::expected<std::string, std::string> {
  auto lines = SplitLines(document);
  auto at = FindTopLevelKey(lines, key);
  if (at == std::string::npos) return std::unexpected(absent);
  lines.erase(lines.begin() + static_cast<long>(at));
  // A stanza removed from the top of the file leaves a leading blank
  // line, and a config that grows one every time something is
  // unmanaged reads as damaged.
  if (at < lines.size() && lines[at].empty() &&
      (at == 0 || lines[at - 1].empty())) {
    lines.erase(lines.begin() + static_cast<long>(at));
  }
  return Join(lines);
}

}  // namespace

auto ClearHostname(std::string_view document)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto out = DropTopLevelKey(document, "hostname",
                             "the system configuration does not "
                             "manage the hostname");
  if (!out) return out;
  auto parsed = Reparse(*out);
  if (!parsed) return std::unexpected(parsed.error());
  if (!parsed->hostname.empty()) {
    return std::unexpected(
        "the edit did not take — nothing was changed");
  }
  return out;
}

auto ClearTimezone(std::string_view document)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto out = DropTopLevelKey(document, "timezone",
                             "the system configuration does not "
                             "manage the timezone");
  if (!out) return out;
  auto parsed = Reparse(*out);
  if (!parsed) return std::unexpected(parsed.error());
  if (!parsed->timezone.empty()) {
    return std::unexpected(
        "the edit did not take — nothing was changed");
  }
  return out;
}

auto SetTimezone(std::string_view document, const std::string& tz)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  if (tz.empty()) {
    return std::unexpected("a timezone cannot be empty");
  }
  auto lines = SplitLines(document);
  auto existing = FindTopLevelKey(lines, "timezone");
  if (existing != std::string::npos) {
    lines[existing] = std::format("timezone: {}", tz);
  } else {
    // Under `hostname` when there is one, so identity reads together.
    auto host = FindTopLevelKey(lines, "hostname");
    const auto at = (host == std::string::npos) ? 0 : host + 1;
    lines.insert(lines.begin() + static_cast<long>(at),
                 std::format("timezone: {}", tz));
    if (host == std::string::npos) {
      lines.insert(lines.begin() + 1, "");
    }
  }
  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  if (parsed->timezone != tz) {
    return std::unexpected(
        "the edit did not take — nothing was changed");
  }
  return out;
}

auto SetEditor(std::string_view document, const std::string& name)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  if (!FindEditor(name)) {
    return std::unexpected(std::format(
        "'{}' is not an editor this box runs: one of {}", name,
        EditorNames()));
  }
  auto lines = SplitLines(document);
  auto existing = FindTopLevelKey(lines, "editor");
  if (existing != std::string::npos) {
    lines[existing] = std::format("editor: {}", name);
  } else {
    // With the box's other scalars when it has them, else on top.
    std::size_t at = 0;
    for (const char* key : {"timezone", "hostname"}) {
      const auto i = FindTopLevelKey(lines, key);
      if (i != std::string::npos) {
        at = i + 1;
        break;
      }
    }
    lines.insert(lines.begin() + static_cast<long>(at),
                 std::format("editor: {}", name));
    if (at == 0) lines.insert(lines.begin() + 1, "");
  }
  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  if (parsed->editor != name) {
    return std::unexpected(
        "the edit did not take — nothing was changed");
  }
  return out;
}

auto ClearEditor(std::string_view document)
    -> std::expected<std::string, std::string> {
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto out = DropTopLevelKey(document, "editor",
                             "no editor is configured");
  if (!out) return out;
  auto parsed = Reparse(*out);
  if (!parsed) return std::unexpected(parsed.error());
  if (!parsed->editor.empty()) {
    return std::unexpected(
        "the edit did not take — nothing was changed");
  }
  return out;
}

namespace {

/// The line index of the `- to: <dest>` entry for `dest` in the
/// top-level `routes:` list, plus the half-open range of its body.
/// `found` is false when the destination is not present.
struct RouteItem {
  bool found = false;
  std::size_t dash = 0;
  std::size_t end = 0;
  std::size_t dash_indent = 0;
};

auto FindRouteItem(const Lines& lines, const std::string& dest)
    -> RouteItem {
  RouteItem out;
  auto header = FindTopLevelKey(lines, "routes");
  if (header == std::string::npos) return out;
  auto [begin, end] = BlockRange(lines, header);
  std::size_t cur_dash = std::string::npos;
  std::size_t cur_indent = 0;
  bool matched = false;
  for (std::size_t i = begin; i < end; ++i) {
    if (IsBlankOrComment(lines[i])) continue;
    const auto ind = Indent(lines[i]);
    const bool is_dash = lines[i][ind] == '-';
    if (is_dash) {
      if (matched) {
        out.found = true;
        out.dash = cur_dash;
        out.end = i;
        out.dash_indent = cur_indent;
        return out;
      }
      cur_dash = i;
      cur_indent = ind;
      matched = false;
    }
    // `to:` may sit on the dash line itself (`- to: x`) or below it.
    const auto pos = lines[i].find("to:");
    if (pos != std::string::npos && cur_dash != std::string::npos) {
      auto rest = lines[i].substr(pos + 3);
      while (!rest.empty() && rest.front() == ' ') rest.erase(0, 1);
      while (!rest.empty() &&
             (rest.back() == ' ' || rest.back() == '\r')) {
        rest.pop_back();
      }
      if (rest == dest) matched = true;
    }
  }
  if (matched && cur_dash != std::string::npos) {
    out.found = true;
    out.dash = cur_dash;
    out.end = end;
    out.dash_indent = cur_indent;
  }
  return out;
}

}  // namespace

auto SetRoute(std::string_view document, const std::string& dest,
              const std::string& via, const std::string& iface,
              int metric)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto lines = SplitLines(document);
  // Replace rather than append when the destination is already
  // there. Two entries for one prefix is a real configuration (a
  // primary and a backup with different metrics) but it is not what
  // `set route` means -- `set` is idempotent everywhere else on this
  // box, and a second silent entry would leave the operator with a
  // route they did not know they still had.
  auto existing = FindRouteItem(lines, dest);
  if (existing.found) {
    lines.erase(lines.begin() + static_cast<long>(existing.dash),
                lines.begin() + static_cast<long>(existing.end));
  }

  Lines entry;
  entry.push_back(std::format("  - to: {}", dest));
  entry.push_back(std::format("    via: {}", via));
  if (!iface.empty()) {
    entry.push_back(std::format("    interface: {}", iface));
  }
  if (metric != 0) {
    entry.push_back(std::format("    metric: {}", metric));
  }

  auto header = FindTopLevelKey(lines, "routes");
  if (header == std::string::npos) {
    // No block yet. Append at the end rather than guess a position:
    // the file's existing order is the operator's, not ours.
    if (!lines.empty() && lines.back().empty()) lines.pop_back();
    lines.push_back("routes:");
    for (auto& l : entry) lines.push_back(std::move(l));
    lines.push_back("");
  } else {
    auto [begin, end] = BlockRange(lines, header);
    lines.insert(lines.begin() + static_cast<long>(end),
                 entry.begin(), entry.end());
  }
  return Join(lines);
}

auto ClearRoute(std::string_view document, const std::string& dest)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto lines = SplitLines(document);
  auto item = FindRouteItem(lines, dest);
  if (!item.found) {
    return std::unexpected(std::format(
        "no route to {} is configured", dest));
  }
  lines.erase(lines.begin() + static_cast<long>(item.dash),
              lines.begin() + static_cast<long>(item.end));
  // Drop the block when it held only that one route, so removing the
  // last route leaves no empty `routes:` key behind for the parser
  // to read as a list of nothing.
  auto header = FindTopLevelKey(lines, "routes");
  if (header != std::string::npos) {
    auto [begin, end] = BlockRange(lines, header);
    bool any = false;
    for (std::size_t i = begin; i < end; ++i) {
      if (!IsBlankOrComment(lines[i])) any = true;
    }
    if (!any) {
      lines.erase(lines.begin() + static_cast<long>(header),
                  lines.begin() + static_cast<long>(end));
    }
  }
  return Join(lines);
}

auto SetNtp(std::string_view document, const std::string& zone,
            const std::vector<std::string>& upstreams, bool serve)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto model = RequireDeclaredZone(document, zone);
  if (!model) return std::unexpected(model.error());

  std::string list;
  for (const auto& u : upstreams) {
    if (!list.empty()) list += ", ";
    list += u;
  }
  const std::string upstream_line = std::format("[{}]", list);
  const std::string serve_line = serve ? "true" : "false";

  auto lines = SplitLines(document);
  auto opened = OpenServiceSequence(&lines, "ntp");
  if (!opened) return std::unexpected(opened.error());
  const auto& seq = *opened;
  auto existing = FindServiceItem(lines, seq, zone);
  if (existing) {
    const std::string pad(existing->dash_indent + 2, ' ');
    auto ul = ItemKeyLine(lines, *existing, "upstream");
    if (ul != std::string::npos) {
      lines[ul] = std::format("{}upstream: {}", pad, upstream_line);
    } else {
      lines.insert(lines.begin() + static_cast<long>(existing->end),
                   std::format("{}upstream: {}", pad, upstream_line));
    }
    auto sl = ItemKeyLine(lines, *existing, "serve");
    if (sl != std::string::npos) {
      lines[sl] = std::format("{}serve: {}", pad, serve_line);
    } else {
      lines.insert(lines.begin() + static_cast<long>(existing->end),
                   std::format("{}serve: {}", pad, serve_line));
    }
  } else {
    const std::string pad(seq.item_indent, ' ');
    Lines block = {std::format("{}- zone: {}", pad, zone)};
    if (!upstreams.empty()) {
      block.push_back(
          std::format("{}  upstream: {}", pad, upstream_line));
    }
    block.push_back(std::format("{}  serve: {}", pad, serve_line));
    lines.insert(lines.begin() + static_cast<long>(seq.end),
                 block.begin(), block.end());
  }

  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  for (const auto& n : parsed->ntp) {
    if (n.bind.zone != zone) continue;
    if (n.upstreams == upstreams && n.serve == serve) return out;
    return std::unexpected(
        "the edit did not take — nothing was changed");
  }
  return std::unexpected(
      "the edit did not take — nothing was changed");
}

auto ClearNtp(std::string_view document, const std::string& zone)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto lines = SplitLines(document);
  auto services = FindTopLevelKey(lines, "services");
  if (services == std::string::npos) {
    return std::unexpected(
        "the system configuration declares no services");
  }
  auto [sbegin, send] = BlockRange(lines, services);
  auto key = FindChildKey(lines, sbegin, send, "ntp");
  if (key == std::string::npos) {
    return std::unexpected(
        "no time service is declared in the system configuration");
  }
  auto [kbegin, kend] =
      KeyBlockRange(lines, key, Indent(lines[key]), send);
  ServiceSequence s{kbegin, kend, 4};
  auto item = FindServiceItem(lines, s, zone);
  if (!item) {
    return std::unexpected(
        std::format("no time service is bound to zone '{}'", zone));
  }
  EraseServiceItem(&lines, "ntp", *item);
  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  for (const auto& n : parsed->ntp) {
    if (n.bind.zone == zone) {
      return std::unexpected(
          "the edit did not take — nothing was changed");
    }
  }
  return out;
}

auto ClearDnsForwarder(std::string_view document,
                       const std::string& zone)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto lines = SplitLines(document);
  auto services = FindTopLevelKey(lines, "services");
  if (services == std::string::npos) {
    return std::unexpected(
        "the system configuration declares no services");
  }
  auto [sbegin, send] = BlockRange(lines, services);
  auto key = FindChildKey(lines, sbegin, send, "dns");
  if (key == std::string::npos) {
    return std::unexpected(
        "no DNS forwarder is declared in the system configuration");
  }
  auto [kbegin, kend] =
      KeyBlockRange(lines, key, Indent(lines[key]), send);
  ServiceSequence s{kbegin, kend, 4};
  auto item = FindServiceItem(lines, s, zone);
  if (!item) {
    return std::unexpected(std::format(
        "no DNS forwarder is bound to zone '{}'", zone));
  }
  EraseServiceItem(&lines, "dns", *item);
  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  for (const auto& d : parsed->dns) {
    if (d.bind.zone == zone) {
      return std::unexpected(
          "the DNS forwarder is still there — nothing was changed");
    }
  }
  return out;
}

namespace {

/// The interface `name` in a parsed document, or null.
auto FindInterface(const SystemConfig& cfg, const std::string& name)
    -> const Interface* {
  for (const auto& i : cfg.interfaces) {
    if (i.name == name) return &i;
  }
  return nullptr;
}

/// Who holds the default gateway in `cfg`, as a clause for a
/// sentence: "interface 'wan0' has gateway 10.0.0.1", or "no
/// interface has a gateway".
auto GatewayHolders(const SystemConfig& cfg) -> std::string {
  std::string out;
  for (const auto& i : cfg.interfaces) {
    if (i.gateway.empty()) continue;
    if (!out.empty()) out += ", ";
    out += std::format("interface '{}' has gateway {}", i.name,
                       i.gateway);
  }
  return out.empty() ? "no interface has a gateway" : out;
}

}  // namespace

auto SetInterfaceGateway(std::string_view document,
                         const std::string& iface,
                         const std::string& gateway)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto before = Reparse(std::string(document));
  if (!before) return std::unexpected(before.error());
  const auto* port = FindInterface(*before, iface);
  if (port == nullptr) {
    return std::unexpected(std::format(
        "interface '{}' is not declared in the system configuration. "
        "Nothing was changed. `set address {} <addr/prefix>` declares "
        "it and gives it the address a gateway is reached from",
        iface, iface));
  }
  if (port->mode == AddressMode::kDhcpClient) {
    return std::unexpected(std::format(
        "interface '{}' takes its address from DHCP, and the lease "
        "names its router: a gateway set here would not be used. "
        "Nothing was changed. Give it a static address first (`set "
        "address {} <addr/prefix>`) if this box should choose",
        iface, iface));
  }
  if (port->mode != AddressMode::kStatic) {
    return std::unexpected(std::format(
        "interface '{}' has no address, so no gateway is reachable "
        "on it. Nothing was changed. `set address {} <addr/prefix>` "
        "first",
        iface, iface));
  }
  if (auto no = CheckGateway(iface, port->address, gateway)) {
    return std::unexpected(std::format(
        "{}. Nothing was changed.{}", no->message,
        no->hint.empty() ? std::string() : " (" + no->hint + ")"));
  }
  for (const auto& other : before->interfaces) {
    if (other.name == iface || other.gateway.empty()) continue;
    return std::unexpected(std::format(
        "interface '{}' already has the default gateway ({}), and a "
        "box has one IPv4 default route. Nothing was changed. `no "
        "gateway {}` first",
        other.name, other.gateway, other.name));
  }
  for (const auto& r : before->routes) {
    const auto to = ParseCidr4(r.to);
    if (!to || to->bits != 0) continue;
    return std::unexpected(std::format(
        "a default route is already configured (route to {} via {}), "
        "and a box has one IPv4 default route. Nothing was changed. "
        "`no route {}` first",
        r.to, r.via, r.to));
  }

  auto lines = SplitLines(document);
  const auto ifaces = FindTopLevelKey(lines, "interfaces");
  if (ifaces == std::string::npos) {
    return std::unexpected(
        "the system configuration declares no interfaces");
  }
  auto [begin, end] = BlockRange(lines, ifaces);
  const auto entry = FindChildKey(lines, begin, end, iface);
  if (entry == std::string::npos) {
    return std::unexpected(std::format(
        "interface '{}' is declared in a form this edit cannot "
        "rewrite. Nothing was changed; add `gateway: {}` to it in "
        "the system configuration",
        iface, gateway));
  }
  SetEntryKey(&lines, entry, "gateway", gateway);
  auto text = Join(lines);
  auto after = Reparse(text);
  if (!after) return std::unexpected(after.error());
  const auto* edited = FindInterface(*after, iface);
  if (edited == nullptr || edited->gateway != gateway) {
    return std::unexpected(
        "the edit did not take. Nothing was changed");
  }
  return text;
}

auto ClearInterfaceGateway(std::string_view document,
                           const std::string& iface)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto before = Reparse(std::string(document));
  if (!before) return std::unexpected(before.error());
  const auto* port = FindInterface(*before, iface);
  if (port == nullptr) {
    return std::unexpected(std::format(
        "interface '{}' is not declared in the system configuration "
        "({}). Nothing was changed",
        iface, GatewayHolders(*before)));
  }
  if (port->gateway.empty()) {
    return std::unexpected(std::format(
        "interface '{}' has no gateway in the system configuration, "
        "so there is nothing to remove ({}). Nothing was changed. "
        "`show routes` lists the routes",
        iface, GatewayHolders(*before)));
  }
  auto lines = SplitLines(document);
  const auto ifaces = FindTopLevelKey(lines, "interfaces");
  if (ifaces == std::string::npos) {
    return std::unexpected(
        "the system configuration declares no interfaces");
  }
  auto [begin, end] = BlockRange(lines, ifaces);
  const auto entry = FindChildKey(lines, begin, end, iface);
  std::size_t line = std::string::npos;
  if (entry != std::string::npos) {
    auto [body_begin, body_end] = BlockRange(lines, entry);
    line = FindChildKey(lines, body_begin, body_end, "gateway");
  }
  if (line == std::string::npos) {
    return std::unexpected(std::format(
        "interface '{}' is declared in a form this edit cannot "
        "rewrite. Nothing was changed; remove its `gateway:` in the "
        "system configuration",
        iface));
  }
  lines.erase(lines.begin() + static_cast<long>(line));
  auto text = Join(lines);
  auto after = Reparse(text);
  if (!after) return std::unexpected(after.error());
  const auto* edited = FindInterface(*after, iface);
  if (edited == nullptr || !edited->gateway.empty()) {
    return std::unexpected(
        "the edit did not take. Nothing was changed");
  }
  return text;
}

auto ClearInterfaceZone(std::string_view document,
                        const std::string& iface)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto lines = SplitLines(document);
  auto ifaces = FindTopLevelKey(lines, "interfaces");
  if (ifaces == std::string::npos) {
    return std::unexpected(
        "the system configuration declares no interfaces");
  }
  auto [begin, end] = BlockRange(lines, ifaces);
  auto entry = FindChildKey(lines, begin, end, iface);
  if (entry == std::string::npos) {
    return std::unexpected(std::format(
        "interface '{}' is not declared in the system "
        "configuration",
        iface));
  }
  auto [body_begin, body_end] = BlockRange(lines, entry);
  auto zone_line = FindChildKey(lines, body_begin, body_end, "zone");
  if (zone_line != std::string::npos) {
    lines.erase(lines.begin() + static_cast<long>(zone_line));
  }
  return VerifyInterfaceZone(Join(lines), iface, "");
}

auto SetSshSetting(std::string_view document, const std::string& key,
                   const std::string& value)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  if (key != "enabled" && key != "port" && key != "password" &&
      key != "root_login") {
    return std::unexpected(std::format(
        "'{}' is not an SSH setting: enabled, port, password or "
        "root_login",
        key));
  }
  if (key != "password" && value.empty()) {
    return std::unexpected(std::format("ssh.{} needs a value", key));
  }
  auto lines = SplitLines(document);
  auto header = FindTopLevelKey(lines, "ssh");
  if (header == std::string::npos) {
    // At the end: who may sign in is read after what the box is.
    while (!lines.empty() && lines.back().empty()) lines.pop_back();
    if (!lines.empty()) lines.push_back("");
    lines.push_back("ssh:");
    header = lines.size() - 1;
  } else if (lines[header] != "ssh:") {
    // `ssh: {}` or `ssh: ~`: the empty forms become a block.
    const auto rest = lines[header].substr(4);
    const auto first = rest.find_first_not_of(' ');
    const auto word = first == std::string::npos ? std::string()
                                                 : rest.substr(first);
    if (!word.empty() && word != "{}" && word != "~" && word != "null" &&
        !word.starts_with("#")) {
      return std::unexpected(
          "ssh: is written inline; edit it as a block first");
    }
    lines[header] = "ssh:";
  }
  auto [begin, end] = BlockRange(lines, header);
  const auto at = FindChildKey(lines, begin, end, key);
  std::size_t indent = 2;
  for (std::size_t i = begin; i < end; ++i) {
    if (!IsBlankOrComment(lines[i])) {
      indent = Indent(lines[i]);
      break;
    }
  }
  const auto line = std::string(indent, ' ') + key + ": " + value;
  if (value.empty()) {
    if (at != std::string::npos) {
      lines.erase(lines.begin() + static_cast<long>(at));
    }
  } else if (at != std::string::npos) {
    lines[at] = line;
  } else {
    lines.insert(lines.begin() + static_cast<long>(end), line);
  }
  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  if (!parsed->ssh.stated) {
    return std::unexpected("the edit did not take: nothing was changed");
  }
  return out;
}

auto ClearSsh(std::string_view document)
    -> std::expected<std::string, std::string> {
  // Any valid shape of the document, in the one the editor edits
  // (f/sysconfig/yaml_shape.h).
  const std::string shaped = EditorShape(document);
  document = shaped;
  auto lines = SplitLines(document);
  const auto header = FindTopLevelKey(lines, "ssh");
  if (header == std::string::npos) {
    return std::unexpected(
        "the system configuration does not manage SSH");
  }
  const auto [begin, end] = BlockRange(lines, header);
  (void)begin;
  lines.erase(lines.begin() + static_cast<long>(header),
              lines.begin() + static_cast<long>(end));
  while (!lines.empty() && lines.back().empty()) lines.pop_back();
  auto out = Join(lines);
  auto parsed = Reparse(out);
  if (!parsed) return std::unexpected(parsed.error());
  if (parsed->ssh.stated) {
    return std::unexpected("the edit did not take: nothing was changed");
  }
  return out;
}

}  // namespace f::sysconfig
