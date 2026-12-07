/// @file verbs.cc
/// @brief The words of `set table`, `set rule` and `ban`. See verbs.h.

#include "adapters/fw/verbs.h"

#include <algorithm>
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
  return "set rule <zone> allow|drop|count <name> [tcp|udp|icmp] "
         "[<port>...] [from <cidr>|from table <t>] [to <cidr>|to table "
         "<t>] [limit <packets/s>] [at <position>|replace <position>]";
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
  } else if (out.rule.action != "allow" && out.rule.action != "drop") {
    return std::unexpected(std::format(
        "'{}' is not an action this verb writes: allow, drop or count "
        "<name>",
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
    if (word == "tcp" || word == "udp" || word == "icmp") {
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

}  // namespace einheit::adapters::fw
