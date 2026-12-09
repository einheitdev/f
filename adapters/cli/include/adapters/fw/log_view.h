/// @file log_view.h
/// @brief `show log`: the journal of f's units, as the console's Logs
/// page reads it, at a terminal.
///
/// The source is the console's: f-confd's `journal` verb
/// (f/confd/journal_verb.h), which reads the units of one allow-list
/// (f/confd/journal_units.h) with the filters that verb takes. So a
/// question asked here and the same question asked of Settings, Logs
/// are the same flags to the same verb, and get the same lines.
///
/// Everything here is decided without a terminal, a daemon or a clock:
/// the grammar of the arguments, the flags they become, how an entry
/// is drawn, and the loop that follows new lines. The shell and the
/// transport only connect these to the real things (log_command.h).
#ifndef INCLUDE_ADAPTERS_FW_LOG_VIEW_H_
#define INCLUDE_ADAPTERS_FW_LOG_VIEW_H_

#include <chrono>
#include <cstdint>
#include <ctime>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

#include "einheit/cli/render/terminal_caps.h"
#include "einheit/cli/render/theme.h"

namespace einheit::adapters::fw {

/// The lines `show log` shows when it is not told: the newest 50.
inline constexpr int kLogDefaultLines = 50;

/// What `show log` was asked, as typed.
struct LogRequest {
  /// Unit words of the allow-list; empty is every one of them.
  std::vector<std::string> units;
  /// The least urgent priority shown, 0 (emerg) to 7 (debug).
  int priority = 6;
  /// Literal text a message must contain, any case.
  std::string grep;
  /// The two ends of the period, in the time grammar; empty is open.
  std::string since;
  std::string until;
  /// The newest this many.
  int lines = kLogDefaultLines;
  /// Whether `lines` was given rather than defaulted.
  bool lines_given = false;
  /// Keep printing new lines until interrupted.
  bool follow = false;
};

/// The usage line of `show log`, for its help and its refusals.
auto LogUsage() -> std::string;

/// The priority a word or digit names: emerg, alert, crit, err (or
/// error), warning (or warn), notice, info, debug, or 0 to 7.
auto PriorityOf(std::string_view word) -> std::optional<int>;

/// A priority's word, as the console writes it.
auto LogPriorityWord(int priority) -> std::string;

/// The words a unit may be asked by, in the allow-list's order.
auto LogUnitWords() -> std::vector<std::string>;

/// `show log`'s arguments.
///
/// Unit words anywhere; `priority <p>`; `lines <n>` (1 to 5000);
/// `grep <text>`, whose text runs to the next keyword (`priority`,
/// `grep`, `since`, `until`, `lines`, `follow`) and may be quoted;
/// `since <t>` and `until <t>`, whose time runs to the next keyword
/// or unit word; `follow`. A bare number is `lines <n>`, as `show log
/// <lines>` always was.
auto ParseLogArgs(const std::vector<std::string>& args)
    -> std::expected<LogRequest, std::string>;

/// What Tab offers after `args` (the words typed after `show log`,
/// `logs` or `log explore`): after `priority` the priorities, after
/// `since` or `until` a few times, after `lines` a few counts, after
/// `grep` nothing (the text is the operator's), and otherwise the unit
/// words not yet named and the keywords not yet used (`follow` only
/// when `follow` is allowed). Unfiltered: the framework keeps what
/// starts with the word being typed. Cheap; it runs on a key press.
auto LogCompletions(const std::vector<std::string>& args, bool follow)
    -> std::vector<std::string>;

/// The arguments that ask `r` again: `ParseLogArgs` of them is `r`.
auto LogArgs(const LogRequest& r) -> std::vector<std::string>;

/// Reads one end of a period: the text, the clock (seconds since the
/// epoch), and the box's zone as seconds east of UTC. Seconds since
/// the epoch, or why not. The time range picker's grammar
/// (adapters/fw/time_range.h) is the one behind it.
using TimePointParser = std::function<std::expected<int64_t, std::string>(
    std::string_view text, int64_t now, int64_t zone_offset_s)>;

/// The two ends of `r` as seconds since the epoch; 0 is open.
struct LogPeriod {
  int64_t since_s = 0;
  int64_t until_s = 0;
};

/// The ends of `r`, read by `parse`. Refused: an end that does not
/// read, a start that is not before the end, `until` with `follow`.
auto ResolveLogPeriod(const LogRequest& r, int64_t now,
                      int64_t zone_offset_s, const TimePointParser& parse)
    -> std::expected<LogPeriod, std::string>;

/// Flags of f-confd's `journal` verb.
using JournalFlags = std::unordered_map<std::string, std::string>;

/// The `journal` verb's flags for `r` over `period`, for at most
/// `limit` entries, after the cursor `after` when it is not empty.
auto LogJournalFlags(const LogRequest& r, const LogPeriod& period,
                     int limit, std::string_view after = {})
    -> JournalFlags;

/// The entries of the verb's answer, oldest first; none when it has
/// none or is not one.
auto LogEntries(const nlohmann::json& answer) -> nlohmann::json;

/// How an entry is drawn at a terminal.
struct LogStyle {
  /// Colours; nothing is coloured without one.
  std::optional<einheit::cli::render::Theme> theme;
  /// Line drawing characters, or ASCII.
  bool unicode = true;
  /// The terminal's width; 0 is unbounded: one line an entry, as a
  /// pipe into grep wants.
  std::size_t width = 80;
  /// Seconds since the epoch to the box's calendar; unset is the
  /// process's own zone (localtime_r), which on the box is the box's.
  std::function<std::tm(int64_t)> calendar;
  /// The zone's name for the header (`CET`, `UTC`); empty says none.
  std::string zone;
};

/// The style for a terminal of `caps` drawn in `theme`.
auto LogStyleFor(const einheit::cli::render::TerminalCaps& caps,
                 const einheit::cli::render::Theme& theme) -> LogStyle;

/// The time column of an entry: `Dec 09 14:03:22`, in the box's zone.
auto LogTime(int64_t us, const LogStyle& style) -> std::string;

/// A message as a terminal may be given it. A log line is written by
/// whoever reached a logging daemon, and an escape sequence in it
/// would be obeyed by the terminal of whoever reads it: C0 controls
/// become `^X`, a tab a space, DEL `^?`, a C1 control `<U+0085>`.
/// Newlines stay.
auto LogPrintable(std::string_view message) -> std::string;

/// The header line: TIME (with the zone's name), UNIT, PRIORITY,
/// MESSAGE.
auto FormatLogHeader(const LogStyle& style) -> std::string;

/// One entry: a line, and the message's further lines under the
/// message column when it is wider than the terminal.
auto FormatLogEntry(const nlohmann::json& entry, const LogStyle& style)
    -> std::string;

/// An entry as one JSON line, the shape the console's JSON export
/// writes: the entry without its cursor, `time` in UTC with
/// microseconds, `priority` as its word.
auto LogJsonLine(const nlohmann::json& entry) -> std::string;

/// What `show log` says when no line matched, naming the filter.
auto LogNothingMatched(const LogRequest& r) -> std::string;

/// One end of a period in the console's time grammar
/// (adapters/fw/time_range.h: now, now-1h, 2d, an ISO time, @<s>), an
/// ISO time without a zone read in the box's, and three words of the
/// box's calendar: `today` and `yesterday` (their midnight) and a
/// clock time, `10:00` or `10:00:30` (today at it). The
/// TimePointParser `show log` reads `since` and `until` with.
auto LogTimePoint(std::string_view text, int64_t now,
                  int64_t zone_offset_s)
    -> std::expected<int64_t, std::string>;

/// The period in words, as the console says it (TimeRangeWords):
/// `Last 2 hours`, `Today`, `Yesterday`, `9 Dec 10:00 to 14:30`;
/// `until 10:00` for an end alone; empty for any time.
auto LogPeriodWords(const LogRequest& r, const LogPeriod& p, int64_t now,
                    int64_t zone_offset_s) -> std::string;

/// The line above the table: the filter and the period in words, e.g.
/// `fd, warning and more urgent; Last 2 hours`.
auto LogCaption(const LogRequest& r, const LogPeriod& p, int64_t now,
                int64_t zone_offset_s) -> std::string;

/// Asks the journal: the flags, and the verb's answer or why there is
/// none.
using JournalSource = std::function<std::expected<nlohmann::json,
                                                  std::string>(
    const JournalFlags& flags)>;

/// What following needs of the world.
struct FollowIo {
  /// The journal.
  JournalSource ask;
  /// Where lines go.
  std::function<void(const std::string&)> write;
  /// Waits up to the interval; true when following is to stop.
  std::function<bool(std::chrono::milliseconds)> wait;
  /// Between two asks.
  std::chrono::milliseconds interval{1000};
  /// When following started, seconds since the epoch: the place to
  /// follow from when the journal holds nothing of the units yet.
  int64_t started_s = 0;
};

/// How an entry is written while following: drawn or a JSON line.
using EntryWriter = std::function<std::string(const nlohmann::json&)>;

/// `show log ... follow`: the newest `r.lines` that match, then every
/// new one as it arrives, until `io.wait` says stop. The first answer
/// that fails ends it with why; a later one is said once and asked
/// again. The newest entry's cursor carries the place across asks,
/// and when nothing matched yet the newest entry of any of the units
/// does, so a line written in between is not missed.
/// @param header Written first, once; may be empty.
/// @returns How many entries were written, or why it could not start.
auto FollowLog(const LogRequest& r, const LogPeriod& period,
               const FollowIo& io, const EntryWriter& entry,
               const std::string& header)
    -> std::expected<std::size_t, std::string>;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_LOG_VIEW_H_
