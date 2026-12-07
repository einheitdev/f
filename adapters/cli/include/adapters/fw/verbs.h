/// @file verbs.h
/// @brief What the words of `set table`, `set rule` and `ban` mean,
/// as functions of the words.
///
/// The edits themselves are the console's (`policy_tables.h`,
/// `policy_builder.h`): a table or a rule written at this prompt is
/// the one the console's form writes. What is here is only the reading
/// of a command line into the form's fields, and the choice of a table
/// for `ban`, kept apart from the transport so that every refusal can
/// be held by a test.

#ifndef INCLUDE_ADAPTERS_FW_VERBS_H_
#define INCLUDE_ADAPTERS_FW_VERBS_H_

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/policy_builder.h"
#include "adapters/fw/policy_tables.h"

namespace einheit::adapters::fw {

/// `set table <name> [kind <k>] [max <n>] [ttl <seconds>|none]
/// [source <path>|none] [writable on|off]`: the declaration to write.
///
/// @param words Everything after the name.
/// @param existing The table as the policy declares it now, or
///   nothing for a new one. What the words do not say is kept.
auto ParseTableWords(const std::string& name,
                     const std::vector<std::string>& words,
                     const std::optional<TableDecl>& existing)
    -> std::expected<TableDecl, std::string>;

/// What `set rule` was asked for.
struct RuleWords {
  BuilderRule rule;
  /// 1-based position to insert at; 0 for where a rule can still match.
  int at = 0;
  /// 1-based position of the statement to replace; 0 for none.
  int replace = 0;
  /// True when the rule uses nothing the first `set rule` could not
  /// say (one action, one port, addresses), at no chosen position.
  bool plain = true;
};

/// `set rule <zone> allow|drop|count <name> [tcp|udp|icmp] [<port>...]
/// [from <cidr>|from table <t>] [to <cidr>|to table <t>] [limit <n>]
/// [at <position>|replace <position>]`.
///
/// @param words Everything after the zone.
auto ParseRuleWords(const std::vector<std::string>& words)
    -> std::expected<RuleWords, std::string>;

/// The usage line of `set rule`, for a refusal's hint.
auto RuleUsage() -> std::string;

/// Which table a `ban` or `unban` goes to.
struct BanTarget {
  std::string table;
  /// Rules write it (`remember ... in`): an entry is forgotten, not
  /// deleted, and cannot be added by hand.
  bool learned = false;
};

/// A refusal in two parts: what, and the commands that fix it.
struct Refusal {
  std::string message;
  std::string hint;
};

/// Choose the table for `ban <address> [<table>]` (`unban` with
/// `unban` true) from fd's table list (`{tables: [{name, kind,
/// writable, lifetime, loaded}]}`).
///
/// A ban goes into a table of addresses the running policy lets `fd`
/// write. With no such table the refusal is the way to make one: the
/// declaration and the rule that reads it, as commands.
auto PickBanTable(const nlohmann::json& tables, const std::string& wanted,
                  bool unban) -> std::expected<BanTarget, Refusal>;

/// What `show drops` was asked to keep.
struct DropFilter {
  /// The zone the packet was dropped in; empty for any.
  std::string zone;
  /// The source address, or a prefix it is in; empty for any.
  std::string source;
  /// Only events of the last this many seconds; 0 for all held.
  std::int64_t since_s = 0;
  /// `follow` was asked for, which is `watch show drops`.
  bool follow = false;

  auto Empty() const -> bool {
    return zone.empty() && source.empty() && since_s == 0;
  }
};

/// `show drops [zone <z>] [source <address|cidr>] [since <n>s|m|h]
/// [follow]`.
auto ParseDropFilter(const std::vector<std::string>& words)
    -> std::expected<DropFilter, std::string>;

/// fd's drops reply with only the events `filter` keeps, and a
/// `filter` object beside them: `{text, matched, held}`.
/// @param now_ns Wall clock, for `since`.
auto FilterDrops(nlohmann::json reply, const DropFilter& filter,
                 std::int64_t now_ns) -> nlohmann::json;

/// fd's zones reply (the second of two samples) with a `rate` object
/// in the `stats` of every zone that counts: `{allowed_pps,
/// dropped_pps, allowed_bps, dropped_bps, seconds}`, from the
/// difference to `first`. A zone whose counters went backwards (a
/// reload between the samples) gets no rate, not a negative one.
auto ZoneRates(const nlohmann::json& first, nlohmann::json second,
               double seconds) -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_VERBS_H_
