/// @file journal_verb.h
/// @brief f-confd's `journal` verb: the journal of f's own units, and
/// only theirs, for a client that may not read the journal itself.
///
/// The console runs as www-data. The group that may read the whole
/// journal, `systemd-journal`, would give it every unit's log: sshd's
/// failed logins with the names tried, a DHCP client's leases, anything
/// a package logs. So it is not given that group. It asks f-confd,
/// whose socket it already reaches, and f-confd runs `journalctl` with
/// an argument vector this file builds: a unit is one of
/// `JournalUnits()`, never a name the client sent through; a priority
/// is a digit; a time is a number of seconds; the text searched for is
/// matched literally (every character the pattern language reads is
/// escaped); the count is capped. No shell, no match expression, no
/// path. What comes back is the entries' time, unit, priority, process
/// and message, each message cut at 4 KiB.
#ifndef INCLUDE_F_CONFD_JOURNAL_VERB_H_
#define INCLUDE_F_CONFD_JOURNAL_VERB_H_

#include <cstdint>
#include <expected>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "einheit/cli/confd/runtime.h"
#include "einheit/cli/protocol/envelope.h"
#include "f/confd/journal_units.h"

namespace f::confd {

/// The verb's name on the wire.
inline constexpr const char* kJournalVerb = "journal";

/// A message is cut here.
inline constexpr std::size_t kJournalMessageMost = 4096;

/// What a client asks for, checked.
struct JournalQuery {
  /// Words of `JournalUnits()`; empty is every one of them.
  std::vector<std::string> units;
  /// The least urgent priority shown: 0 (emerg) to 7 (debug).
  int priority = 6;
  /// Epoch seconds; 0 is no bound.
  int64_t since_s = 0;
  int64_t until_s = 0;
  /// Literal text the message must contain, any case; empty for any.
  std::string text;
  /// Only entries after this one (a cursor an earlier answer gave).
  std::string after;
  /// The newest this many.
  int limit = 500;
};

/// The query in a request's flags: `units` (comma separated), `priority`,
/// `since`, `until`, `text`, `after`, `limit`. Refused with why: a unit
/// not in the list, a priority not 0 to 7, a time that is not seconds,
/// text over 200 bytes or with a control character, a cursor that is
/// not one, a limit not 1 to `kJournalMost`.
auto ParseJournalQuery(const einheit::cli::protocol::Request& req)
    -> std::expected<JournalQuery, std::string>;

/// `text` as a pattern that matches it literally.
auto LiteralPattern(std::string_view text) -> std::string;

/// The argument vector for `q`, `tool` being journalctl.
auto JournalArgv(const JournalQuery& q, const std::string& tool)
    -> std::vector<std::string>;

/// journalctl's `-o json` output as `{"entries": [...], "cursor": ...}`,
/// oldest first: each entry `{t (epoch microseconds), unit (the word),
/// priority, pid, ident, message, cursor}`. A line that is not an entry
/// is skipped.
auto ParseJournalOutput(std::string_view out) -> nlohmann::json;

/// Runs an argument vector: (exit status, stdout).
using JournalRunner = std::function<std::pair<int, std::string>(
    const std::vector<std::string>&)>;

/// The verb. Answers the JSON of `ParseJournalOutput`.
/// @param tool The journalctl to run.
/// @param run How (f-confd's RealUpdateRunner).
auto JournalVerb(std::string tool, JournalRunner run)
    -> einheit::cli::confd::ProductVerb;

}  // namespace f::confd

#endif  // INCLUDE_F_CONFD_JOURNAL_VERB_H_
