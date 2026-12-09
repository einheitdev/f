/// @file logs_page.h
/// @brief Settings, Logs: the journal of f's own units, filtered, live,
/// and exported, as f-confd's `journal` verb hands it over.
///
/// The console reads no journal file and is in no group that may: what
/// it shows is what f-confd answers for the units of its allow-list
/// (f/confd/journal_verb.h). The judgement of the page is here, not in
/// the handlers, so that a test reaches it: which filter words become
/// which flags, how an entry is shown, what an export is.
#ifndef INCLUDE_ADAPTERS_FW_LOGS_PAGE_H_
#define INCLUDE_ADAPTERS_FW_LOGS_PAGE_H_

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace einheit::adapters::fw {

/// What the page is filtered by, as its address says it.
struct LogFilter {
  /// Unit words; empty is every unit.
  std::vector<std::string> units;
  /// The least urgent priority shown, 0 to 7; 6 (info) by default.
  int priority = 6;
  /// 15m, 1h, 24h or 7d.
  std::string range = "1h";
  /// Literal text, any case.
  std::string text;
};

/// The units the page offers, as `{word, label}`.
auto LogUnits() -> nlohmann::json;

/// The filter from the page's query: `unit` (repeated), `prio`, `range`,
/// `q`. A word that is not a unit, a priority that is not one, a range
/// that is not one, are left out (the default stands): the box judges
/// again (f-confd's ParseJournalQuery).
auto ParseLogFilter(const std::vector<std::string>& units,
                    std::string_view prio, std::string_view range,
                    std::string_view q) -> LogFilter;

/// The `journal` verb's flags for `f` at `now_s`, for at most `limit`
/// entries, after `after` when it is not empty.
auto LogFlags(const LogFilter& f, int64_t now_s, int limit,
              std::string_view after)
    -> std::map<std::string, std::string>;

/// A priority's word: emerg, alert, crit, err, warning, notice, info,
/// debug.
auto PriorityWord(int priority) -> std::string;

/// The rows a template draws from the verb's answer, oldest first (the
/// newest is the last, at the bottom of the page):
/// `{ts (seconds), us, unit, priority, word, state (bad, warn or ""),
/// pid, ident, message}`.
auto LogRows(const nlohmann::json& answer) -> nlohmann::json;

/// An export of the verb's answer, oldest first: `text` is one line an
/// entry, `2026-12-08T21:30:32.123456Z unit[pid] priority: message`;
/// `json` is one JSON object a line.
auto LogExport(const nlohmann::json& answer, std::string_view format)
    -> std::string;

/// The page's data: the filter, the units to choose from, the rows.
auto LogsView(const LogFilter& f, const nlohmann::json& answer,
              const std::string& error) -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_LOGS_PAGE_H_
