/// @file log_explorer.h
/// @brief `log explore`: the journal of f's units, full-screen.
///
/// Split the way the framework's history explorer is
/// (einheit/cli/history_explorer.h): every decision (which line is
/// selected, whether new lines are followed, where a search lands,
/// what a key does, which flags the journal is asked with) is a pure
/// function over LogExplorerModel and is unit-tested; the FTXUI layer
/// (RunLogExplorer) only draws the model and turns keys into the words
/// ExploreKey reads.
///
/// It opens at the bottom, on the newest line, and follows: new lines
/// are appended and the selection stays on the newest. Moving up stops
/// following; what arrives then is counted, not scrolled in, and End
/// goes back to the bottom and follows again.
#ifndef INCLUDE_ADAPTERS_FW_LOG_EXPLORER_H_
#define INCLUDE_ADAPTERS_FW_LOG_EXPLORER_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/log_view.h"

namespace einheit::adapters::fw {

/// The most lines the explorer holds; the oldest go first.
inline constexpr std::size_t kExploreMost = 5000;

/// The lines the explorer loads when `lines` is not given.
inline constexpr int kExploreLoad = 1000;

/// What the explorer is showing: the list, or one of its prompts.
enum class ExploreMode {
  kList,
  /// Typing a search.
  kSearch,
  /// Choosing units.
  kUnits,
  /// Choosing the least urgent priority shown.
  kPriority,
  /// Typing a time range.
  kRange,
  /// One line, whole, with its journal fields.
  kDetail,
};

/// The explorer's whole state. Plain data.
struct LogExplorerModel {
  /// The filter the journal is asked with.
  LogRequest filter;
  /// The filter's period as read, seconds since the epoch.
  LogPeriod period;
  /// When the explorer opened: the place to follow from while the
  /// journal has nothing of the units.
  int64_t started_s = 0;
  /// The box's zone, seconds east of UTC: the period is said in it.
  int64_t zone_offset_s = 0;
  /// The entries, oldest first, as the journal verb gives them.
  std::vector<nlohmann::json> entries;
  /// The newest entry's cursor: new lines are asked for after it.
  std::string cursor;
  /// The selected entry.
  std::size_t selected = 0;
  /// The first entry drawn; kept by ExploreWindow.
  std::size_t top = 0;
  /// Rows the list has on screen; the renderer sets it.
  std::size_t page = 20;
  /// On the newest line, taking new ones as they come.
  bool following = true;
  /// Lines that arrived while not following.
  std::size_t unseen = 0;
  /// The search: matched in the messages, any case, and highlighted.
  std::string search;
  ExploreMode mode = ExploreMode::kList;
  /// What is being typed into a prompt.
  std::string input;
  /// The row of the units or priority menu.
  std::size_t menu = 0;
  /// The units ticked in the units menu, before it is applied.
  std::vector<std::string> ticked;
  /// The outcome of the last action, or why it failed.
  std::string status;
  /// The journal's last refusal, shown until an answer comes.
  std::string error;
};

/// What the caller does after a key.
enum class ExploreAction {
  kNone,
  /// The filter changed: ask the journal again (ExploreQueryFlags) and
  /// give the answer to ExploreReplace.
  kRequery,
  kQuit,
};

/// A new explorer over `filter` read as `period`, opened at `now` in a
/// box `zone_offset_s` east of UTC.
auto NewLogExplorer(LogRequest filter, LogPeriod period, int64_t now,
                    int64_t zone_offset_s = 0) -> LogExplorerModel;

/// The flags of the ask that fills the explorer: the filter, the
/// period, the newest kExploreLoad (or `lines` when it was given).
auto ExploreQueryFlags(const LogExplorerModel& m) -> JournalFlags;

/// The flags of the ask for what is new: after the cursor, or since
/// the start when there is none.
auto ExplorePollFlags(const LogExplorerModel& m) -> JournalFlags;

/// Fill the explorer with an answer of the query: at the bottom,
/// following.
auto ExploreReplace(LogExplorerModel& m, const nlohmann::json& answer)
    -> void;

/// Add an answer of the poll: followed when following, counted when
/// not. Held to kExploreMost, the oldest going first.
auto ExploreAppend(LogExplorerModel& m, const nlohmann::json& answer)
    -> void;

/// Move the selection by `delta`, clamped. Leaving the bottom stops
/// following; reaching it follows again.
auto ExploreMove(LogExplorerModel& m, long delta) -> void;

/// To the newest line, following.
auto ExploreEnd(LogExplorerModel& m) -> void;

/// To the oldest line held.
auto ExploreHome(LogExplorerModel& m) -> void;

/// The first entry drawn so the selection is on screen; also sets
/// `m.top`. Following, the newest is on the last row.
auto ExploreWindow(LogExplorerModel& m) -> std::size_t;

/// Whether an entry's message holds the search.
auto ExploreMatches(const LogExplorerModel& m, std::size_t i) -> bool;

/// Where `needle` is in `text`, any case: [begin, end) byte offsets.
auto MatchSpans(std::string_view text, std::string_view needle)
    -> std::vector<std::pair<std::size_t, std::size_t>>;

/// To the next match: `older` upwards (n), else downwards (N), round
/// the end. False, with the status saying so, when nothing matches.
auto ExploreNextMatch(LogExplorerModel& m, bool older) -> bool;

/// Set the search, and go to the nearest match at or above the
/// selection.
auto ExploreSetSearch(LogExplorerModel& m, std::string needle) -> void;

/// The time range typed into the prompt: `<since>`, `<since> until
/// <until>` or `until <until>`; empty clears it. Read by `parse`.
/// @returns False, with the status saying why, when it does not read.
auto ExploreSetRange(LogExplorerModel& m, std::string_view text,
                     int64_t now, int64_t zone_offset_s,
                     const TimePointParser& parse) -> bool;

/// A key, as the renderer names it: `up`, `down`, `pgup`, `pgdn`,
/// `home`, `end`, `enter`, `esc`, `backspace`, `tab`, `ctrl-c`, or the
/// character typed. The time range prompt is read with `now`,
/// `zone_offset_s` and `parse`.
auto ExploreKey(LogExplorerModel& m, std::string_view key, int64_t now,
                int64_t zone_offset_s, const TimePointParser& parse)
    -> ExploreAction;

/// The selected entry's fields for the detail view, as label and
/// value: time in the box's zone and in UTC, unit, priority, process,
/// identifier, cursor; the message is the last, whole.
auto ExploreDetail(const LogExplorerModel& m, const LogStyle& style)
    -> std::vector<std::pair<std::string, std::string>>;

/// The filter in words, for the explorer's title: the units, the
/// priority, the text, the period as the console says it (LogPeriodWords
/// at `now`), the lines held and, when `zone` is not empty, the zone
/// the times are in.
auto ExploreTitle(const LogExplorerModel& m, int64_t now,
                  const std::string& zone = {}) -> std::string;

/// The line under the list: following, paused with what is new, the
/// status, or the prompt being typed.
auto ExploreStatusLine(const LogExplorerModel& m) -> std::string;

/// The keys, for the last line.
auto ExploreKeysLine(const LogExplorerModel& m) -> std::string;

/// Run the explorer full-screen until `q`. Asks `source` for the
/// filter, then every two seconds for what is new.
/// @param m The model, opened with NewLogExplorer.
/// @param source The journal.
/// @param style The colours and the calendar the lines are drawn with.
/// @param parse Reads the time range prompt.
/// @param zone_offset_s The box's zone, seconds east of UTC.
auto RunLogExplorer(LogExplorerModel& m, const JournalSource& source,
                    const LogStyle& style, const TimePointParser& parse,
                    int64_t zone_offset_s) -> void;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_LOG_EXPLORER_H_
