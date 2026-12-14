/// @file verbs.cc
/// @brief The words of `set table`, `set rule` and `ban`. See verbs.h.

#include "adapters/fw/verbs.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <format>

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

auto Number(const std::string& text) -> std::optional<int> {
  int v = 0;
  const auto* end = text.data() + text.size();
  const auto r = std::from_chars(text.data(), end, v);
  if (text.empty() || r.ec != std::errc() || r.ptr != end) {
    return std::nullopt;
  }
  return v;
}

auto IsAddressKind(const std::string& kind) -> bool {
  return kind.starts_with("ip") || kind.starts_with("cidr");
}

}  // namespace

auto ParseTableWords(const std::string& name,
                     const std::vector<std::string>& words,
                     const std::optional<TableDecl>& existing)
    -> std::expected<TableDecl, std::string> {
  TableDecl d;
  if (existing) d = *existing;
  d.name = name;
  if (!existing && words.empty()) {
    return std::unexpected(std::string(
        "a new table needs at least its kind, its size and where its "
        "entries come from"));
  }
  for (std::size_t i = 0; i < words.size(); i += 2) {
    const auto& key = words[i];
    if (i + 1 >= words.size()) {
      return std::unexpected(std::format("`{}` needs a value", key));
    }
    const auto& value = words[i + 1];
    if (key == "kind") {
      d.kind = value;
    } else if (key == "max") {
      d.max = value;
    } else if (key == "ttl") {
      d.ttl = value == "none" ? std::string() : value;
    } else if (key == "source") {
      d.source = value == "none" ? std::string() : value;
      if (d.source.empty()) d.writable = false;
    } else if (key == "writable") {
      if (value != "on" && value != "off") {
        return std::unexpected(std::string("writable is on or off"));
      }
      d.writable = value == "on";
    } else {
      return std::unexpected(std::format(
          "'{}' is not something a table has here. A table has a kind, "
          "max, ttl, source and writable; anything else is the "
          "editor's",
          key));
    }
  }
  return d;
}

auto RuleUsage() -> std::string {
  return "set rule <zone> allow|drop|reject|count <name>|proxy to "
         "<upstream> [tcp|udp|icmp] "
         "[<port>...] [from <cidr>|from table <t>] [to <cidr>|to table "
         "<t>] [tls.sni|http.host is|ends_with|in <name|.suffix|table>] "
         "[limit <packets/s>] [at <position>|replace <position>]";
}

auto ParseRuleWords(const std::vector<std::string>& words)
    -> std::expected<RuleWords, std::string> {
  RuleWords out;
  if (words.empty()) {
    return std::unexpected(std::string("the rule has no action"));
  }
  std::size_t i = 0;
  out.rule.action = words[i++];
  if (out.rule.action == "count") {
    if (i >= words.size()) {
      return std::unexpected(std::string(
          "`count` needs the counter's name: count <name>"));
    }
    out.rule.counter = words[i++];
    out.plain = false;
  } else if (out.rule.action == "proxy") {
    // `proxy to <upstream>` (LAYER7_REDESIGN.md § 12): TCP, to the
    // ports named, handed to a declared upstream.
    if (i + 1 >= words.size() || words[i] != "to") {
      return std::unexpected(std::string(
          "`proxy` needs its upstream: proxy to <name>, a declared "
          "`upstream`"));
    }
    out.rule.upstream = words[i + 1];
    i += 2;
    out.plain = false;
  } else if (out.rule.action != "allow" && out.rule.action != "drop" &&
             out.rule.action != "reject") {
    return std::unexpected(std::format(
        "'{}' is not an action this verb writes: allow, drop, reject, "
        "count <name> or proxy to <upstream>",
        out.rule.action));
  }
  auto need = [&](const std::string& after) -> std::optional<std::string> {
    if (i >= words.size()) return std::nullopt;
    (void)after;
    return words[i++];
  };
  auto add_ports = [&](const std::string& list) -> std::string {
    std::size_t at = 0;
    while (at <= list.size()) {
      const auto comma = list.find(',', at);
      const auto one = list.substr(
          at, comma == std::string::npos ? std::string::npos : comma - at);
      if (one.find('-') != std::string::npos) {
        return std::format(
            "'{}' is a port range, which neither this verb nor the "
            "console's form writes. List the ports, or write the rule "
            "in the editor (`configure`, `edit`)",
            one);
      }
      const auto port = Number(one);
      if (!port || *port < 1 || *port > 65535) {
        return std::format("'{}' is not a port (1 to 65535)", one);
      }
      out.rule.ports.push_back(*port);
      if (comma == std::string::npos) break;
      at = comma + 1;
    }
    return {};
  };
  while (i < words.size()) {
    const auto word = words[i++];
    if (word == "tls.sni" || word == "http.host") {
      // By name (LAYER7_REDESIGN.md § 7): `tls.sni ends_with
      // .tiktok.com`, `http.host is shop.example`, `tls.sni in
      // blocked_names`.
      if (!out.rule.name_field.empty()) {
        return std::unexpected(std::string(
            "a rule here reads one name: tls.sni or http.host, once"));
      }
      if (i + 1 >= words.size()) {
        return std::unexpected(std::format(
            "`{}` needs a match and a value: `{} is <name>`, `{} "
            "ends_with .<suffix>` or `{} in <table>`",
            word, word, word, word));
      }
      auto op = words[i++];
      if (op == "is" || op == "=") op = "==";
      if (op == "ends-with") op = "ends_with";
      auto value = words[i++];
      if (op == "in" && value == "table") {
        if (i >= words.size()) {
          return std::unexpected(std::string(
              "`in table` needs the table's name"));
        }
        value = words[i++];
      }
      if (op != "==" && op != "ends_with" && op != "in") {
        return std::unexpected(std::format(
            "'{}' is not a way to match a name: is, ends_with or in",
            op));
      }
      if (op != "in") {
        // As f-l7 reads names: case and a trailing dot do not matter.
        std::ranges::transform(value, value.begin(), [](unsigned char c) {
          return static_cast<char>(std::tolower(c));
        });
        if (value.size() > 1 && value.back() == '.') value.pop_back();
      }
      if (op == "ends_with" && !value.empty() && value.front() != '.') {
        return std::unexpected(std::format(
            "a suffix starts with a dot, so it matches whole labels: "
            "`ends_with .{}` matches www.{} and never not{}",
            value, value, value));
      }
      out.rule.name_field = word;
      out.rule.name_op = op;
      out.rule.name_value = value;
      out.plain = false;
    } else if (word == "tcp" || word == "udp" || word == "icmp") {
      out.rule.proto = word;
    } else if (word == "from" || word == "to") {
      auto value = need(word);
      if (!value) {
        return std::unexpected(std::format(
            "`{}` needs an address, a CIDR, or `table <name>`", word));
      }
      std::string table;
      if (*value == "table") {
        auto t = need("table");
        if (!t) {
          return std::unexpected(std::format(
              "`{} table` needs the table's name", word));
        }
        table = *t;
        out.plain = false;
      }
      if (word == "from") {
        (table.empty() ? out.rule.src : out.rule.src_table) =
            table.empty() ? *value : table;
      } else {
        (table.empty() ? out.rule.dst : out.rule.dst_table) =
            table.empty() ? *value : table;
      }
    } else if (word == "port" || word == "ports") {
      auto value = need(word);
      if (!value) {
        return std::unexpected(std::string("`port` needs a number"));
      }
      if (const auto why = add_ports(*value); !why.empty()) {
        return std::unexpected(why);
      }
    } else if (word == "limit") {
      auto value = need(word);
      const auto n = value ? Number(*value) : std::nullopt;
      if (!n || *n < 1) {
        return std::unexpected(std::string(
            "`limit` needs a rate: packets per second for each source "
            "address, from 1"));
      }
      out.rule.limit = *n;
      out.plain = false;
    } else if (word == "at" || word == "replace") {
      auto value = need(word);
      const auto n = value ? Number(*value) : std::nullopt;
      if (!n || *n < 1) {
        return std::unexpected(std::format(
            "`{}` needs a position: the number `show policy <zone>` "
            "gives a statement",
            word));
      }
      if (out.at != 0 || out.replace != 0) {
        return std::unexpected(std::string(
            "a rule goes to one place: `at <position>` or `replace "
            "<position>`, once"));
      }
      (word == "at" ? out.at : out.replace) = *n;
      out.plain = false;
    } else if (!word.empty() &&
               (std::isdigit(static_cast<unsigned char>(word[0])) != 0)) {
      if (const auto why = add_ports(word); !why.empty()) {
        return std::unexpected(why);
      }
    } else {
      return std::unexpected(std::format(
          "'{}' is not part of a rule this verb knows", word));
    }
  }
  if (out.rule.ports.size() > 1) out.plain = false;
  // A proxy takes TCP; `set rule lan proxy to squid 80` says enough.
  if (out.rule.action == "proxy" && out.rule.proto.empty()) {
    out.rule.proto = "tcp";
  }
  if (!out.rule.name_field.empty()) {
    // TLS on 443 and HTTP on 80, unless the words say otherwise. A
    // server name with no protocol holds TCP and QUIC (HTTP/3) alike;
    // `tcp` or `udp` holds the one.
    if (out.rule.proto.empty() && out.rule.name_field == "http.host") {
      out.rule.proto = "tcp";
    }
    if (out.rule.ports.empty() && out.rule.proto != "icmp") {
      out.rule.ports.push_back(DefaultNamePort(out.rule.name_field));
    }
  }
  if (const auto why = RuleRefusal(out.rule); !why.empty()) {
    return std::unexpected(why);
  }
  return out;
}

auto PickBanTable(const json& tables, const std::string& wanted,
                  bool unban) -> std::expected<BanTarget, Refusal> {
  const char* verb = unban ? "unban" : "ban";
  const auto rows = tables.value("tables", json::array());
  auto learned = [](const json& r) {
    return r.value("lifetime", std::string()) == "learned";
  };
  if (!wanted.empty()) {
    for (const auto& r : rows) {
      if (r.value("name", std::string()) != wanted) continue;
      if (learned(r)) {
        if (unban) return BanTarget{wanted, true};
        return std::unexpected(Refusal{
            std::format("table {} is written by the policy's own rules "
                        "(`remember ... in {}`), not by hand. Nothing "
                        "was banned",
                        wanted, wanted),
            "`show tables` lists the tables that are writable; `unban "
            "<address> " + wanted + "` lifts a ban a rule made"});
      }
      if (!r.value("writable", false)) {
        return std::unexpected(Refusal{
            std::format("table {} is not writable: the running policy "
                        "does not let fd change its entries. Nothing "
                        "was changed",
                        wanted),
            std::format("`set table {} writable on` (a policy change, "
                        "with its window), then `{} <address> {}` "
                        "again",
                        wanted, verb, wanted)});
      }
      return BanTarget{wanted, false};
    }
    return std::unexpected(Refusal{
        std::format("the running policy has no table {}. Nothing was "
                    "changed",
                    wanted),
        "`show tables` lists the tables it has"});
  }
  std::vector<BanTarget> fit;
  for (const auto& r : rows) {
    if (!IsAddressKind(r.value("kind", std::string()))) continue;
    const bool l = learned(r);
    if (r.value("writable", false) || (unban && l)) {
      fit.push_back({r.value("name", std::string()), l});
    }
  }
  if (fit.size() == 1) return fit.front();
  if (fit.empty()) {
    if (unban) {
      return std::unexpected(Refusal{
          "the running policy has no table a ban could be in: none "
          "that is writable and none its rules write. Nothing was "
          "changed",
          "`show tables` lists the tables it has"});
    }
    return std::unexpected(Refusal{
        "nothing on this box can take a ban yet: the running policy "
        "declares no writable table of addresses. Nothing was banned",
        "declare one and the rule that reads it, as one change:\n"
        "  einheit-f\n"
        "  configure\n"
        "  set table blocked kind cidr4 max 4096 source "
        "/etc/f/tables/blocked.txt writable on\n"
        "  set rule <zone> drop from table blocked at 1\n"
        "  commit confirmed\n"
        "  confirm\n"
        "then `ban <address>` again. `show policy` names the zones"});
  }
  std::string names;
  for (const auto& t : fit) names += (names.empty() ? "" : ", ") + t.table;
  return std::unexpected(Refusal{
      std::format("{} tables could hold it ({}), and which one is "
                  "yours to say. Nothing was changed",
                  fit.size(), names),
      std::format("{} <address> {}", verb, fit.front().table)});
}

auto ParseDropFilter(const std::vector<std::string>& words)
    -> std::expected<DropFilter, std::string> {
  DropFilter f;
  for (std::size_t i = 0; i < words.size(); ++i) {
    const auto& w = words[i];
    if (w == "follow" || w == "--follow" || w == "-f") {
      f.follow = true;
      continue;
    }
    if (w != "zone" && w != "source" && w != "since") {
      return std::unexpected(std::format(
          "'{}' is not a filter. Drops are filtered by `zone <name>`, "
          "`source <address or prefix>` and `since <n>s|m|h`",
          w));
    }
    if (i + 1 >= words.size()) {
      return std::unexpected(std::format("`{}` needs a value", w));
    }
    const auto& v = words[++i];
    if (w == "zone") {
      f.zone = v;
    } else if (w == "source") {
      // An address, or address/prefix, of either family.
      const auto slash = v.find('/');
      const auto addr = v.substr(0, slash);
      const bool v6 = addr.find(':') != std::string::npos;
      bool ok = !addr.empty() &&
                addr.find_first_not_of(v6 ? "0123456789abcdefABCDEF:."
                                          : "0123456789.") ==
                    std::string::npos;
      if (ok && slash != std::string::npos) {
        const auto bits = Number(v.substr(slash + 1));
        ok = bits && *bits >= 0 && *bits <= (v6 ? 128 : 32);
      }
      if (!ok) {
        return std::unexpected(std::format(
            "'{}' is not an address or a prefix (203.0.113.7, "
            "203.0.113.0/24)",
            v));
      }
      f.source = v;
    } else {
      std::int64_t unit = 1;
      std::string digits = v;
      if (!v.empty() && (v.back() == 's' || v.back() == 'm' ||
                         v.back() == 'h')) {
        unit = v.back() == 's' ? 1 : v.back() == 'm' ? 60 : 3600;
        digits.pop_back();
      }
      const auto n = Number(digits);
      if (!n || *n < 1) {
        return std::unexpected(std::format(
            "'{}' is not a time span: 30s, 10m or 2h", v));
      }
      f.since_s = *n * unit;
    }
  }
  return f;
}

namespace {

/// The bytes of an address literal, or nothing: 4 for IPv4, 16 for
/// IPv6 without `::` shorthand beyond one run.
auto AddressBytes(const std::string& text)
    -> std::optional<std::vector<std::uint8_t>> {
  std::vector<std::uint8_t> out;
  if (text.find(':') == std::string::npos) {
    std::size_t at = 0;
    for (int part = 0; part < 4; ++part) {
      const auto dot = text.find('.', at);
      const auto n = Number(text.substr(
          at, dot == std::string::npos ? std::string::npos : dot - at));
      if (!n || *n < 0 || *n > 255) return std::nullopt;
      out.push_back(static_cast<std::uint8_t>(*n));
      if (dot == std::string::npos) {
        return part == 3 ? std::optional(out) : std::nullopt;
      }
      at = dot + 1;
    }
    return std::nullopt;
  }
  std::vector<std::uint16_t> head;
  std::vector<std::uint16_t> tail;
  bool gap = false;
  std::size_t at = 0;
  if (text.starts_with("::")) {
    gap = true;
    at = 2;
  }
  while (at < text.size()) {
    auto colon = text.find(':', at);
    const auto group = text.substr(
        at, colon == std::string::npos ? std::string::npos : colon - at);
    if (group.empty() || group.size() > 4) return std::nullopt;
    std::uint16_t v = 0;
    const auto r = std::from_chars(group.data(),
                                   group.data() + group.size(), v, 16);
    if (r.ec != std::errc() || r.ptr != group.data() + group.size()) {
      return std::nullopt;
    }
    (gap ? tail : head).push_back(v);
    if (colon == std::string::npos) break;
    at = colon + 1;
    if (at < text.size() && text[at] == ':') {
      if (gap) return std::nullopt;
      gap = true;
      ++at;
    }
  }
  if (head.size() + tail.size() > 8 ||
      (!gap && head.size() + tail.size() != 8)) {
    return std::nullopt;
  }
  std::vector<std::uint16_t> groups = head;
  groups.resize(8 - tail.size(), 0);
  groups.insert(groups.end(), tail.begin(), tail.end());
  for (const auto g : groups) {
    out.push_back(static_cast<std::uint8_t>(g >> 8));
    out.push_back(static_cast<std::uint8_t>(g & 0xff));
  }
  return out;
}

/// Whether `address` is `spec`, or inside it when `spec` is a prefix.
auto AddressMatches(const std::string& address, const std::string& spec)
    -> bool {
  const auto slash = spec.find('/');
  const auto want = AddressBytes(spec.substr(0, slash));
  const auto have = AddressBytes(address);
  if (!want || !have || want->size() != have->size()) return false;
  int bits = static_cast<int>(want->size()) * 8;
  if (slash != std::string::npos) {
    bits = Number(spec.substr(slash + 1)).value_or(bits);
  }
  for (std::size_t i = 0; i < want->size() && bits > 0; ++i, bits -= 8) {
    const std::uint8_t mask =
        bits >= 8 ? 0xff : static_cast<std::uint8_t>(0xff << (8 - bits));
    if (((*want)[i] & mask) != ((*have)[i] & mask)) return false;
  }
  return true;
}

}  // namespace

auto FilterDrops(json reply, const DropFilter& filter, std::int64_t now_ns)
    -> json {
  if (!reply.is_object() || filter.Empty()) return reply;
  const auto events = reply.value("events", json::array());
  json kept = json::array();
  for (const auto& ev : events) {
    if (!filter.zone.empty() &&
        ev.value("zone", std::string()) != filter.zone) {
      continue;
    }
    if (!filter.source.empty() &&
        !AddressMatches(ev.value("src", std::string()), filter.source)) {
      continue;
    }
    if (filter.since_s > 0 &&
        ev.value("time_ns", std::int64_t{0}) <
            now_ns - filter.since_s * 1'000'000'000) {
      continue;
    }
    kept.push_back(ev);
  }
  std::string text;
  auto add = [&](const std::string& part) {
    text += (text.empty() ? "" : ", ") + part;
  };
  if (!filter.zone.empty()) add("zone " + filter.zone);
  if (!filter.source.empty()) add("source " + filter.source);
  if (filter.since_s > 0) {
    add(filter.since_s % 3600 == 0
            ? std::format("the last {} h", filter.since_s / 3600)
        : filter.since_s % 60 == 0
            ? std::format("the last {} min", filter.since_s / 60)
            : std::format("the last {} s", filter.since_s));
  }
  reply["filter"] = {{"text", text},
                     {"matched", kept.size()},
                     {"held", events.size()}};
  reply["events"] = std::move(kept);
  return reply;
}

auto ZoneRates(const json& first, json second, double seconds) -> json {
  if (!second.is_array() || !first.is_array() || seconds <= 0) {
    return second;
  }
  for (auto& z : second) {
    if (!z.is_object() || !z.contains("stats") ||
        !z["stats"].is_object() || !z["stats"].value("enabled", false)) {
      continue;
    }
    const json* before = nullptr;
    for (const auto& f : first) {
      if (f.is_object() && f.value("zone", std::string()) ==
                               z.value("zone", std::string())) {
        before = &f;
      }
    }
    if (before == nullptr || !before->contains("stats") ||
        !(*before)["stats"].is_object()) {
      continue;
    }
    json rate = {{"seconds", seconds}};
    bool ok = true;
    for (const char* name : {"allowed", "dropped"}) {
      for (const char* unit : {"packets", "bytes"}) {
        const auto now = z["stats"].value(name, json::object())
                             .value(unit, std::uint64_t{0});
        const auto was = (*before)["stats"]
                             .value(name, json::object())
                             .value(unit, std::uint64_t{0});
        if (now < was) {
          ok = false;
          continue;
        }
        const double per_s = static_cast<double>(now - was) / seconds;
        rate[std::format("{}_{}", name,
                         std::string(unit) == "packets" ? "pps" : "bps")] =
            std::string(unit) == "packets" ? per_s : per_s * 8.0;
      }
    }
    if (ok) z["stats"]["rate"] = std::move(rate);
  }
  return second;
}

}  // namespace einheit::adapters::fw
