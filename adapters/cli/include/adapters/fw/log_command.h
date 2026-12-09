/// @file log_command.h
/// @brief `show log`, `logs` and `log explore` at the shell: the pure
/// parts (log_view.h, log_explorer.h) joined to the terminal, the
/// transport and the clock.
///
/// They are run here, in the shell's process, and not as a request
/// that comes back to be rendered: `follow` and `log explore` do not
/// come back until they are ended, and a plain `show log` is printed
/// as it is, never through the pager, so that the newest line is the
/// last one, just above the prompt. The lines themselves come through
/// the transport's `log_journal` request, which asks f-confd's
/// `journal` verb (transport.cc).
#ifndef INCLUDE_ADAPTERS_FW_LOG_COMMAND_H_
#define INCLUDE_ADAPTERS_FW_LOG_COMMAND_H_

#include <cstdint>
#include <functional>
#include <optional>

#include "adapters/fw/log_view.h"
#include "adapters/fw/time_range.h"
#include "einheit/cli/command_tree.h"
#include "einheit/cli/shell.h"

namespace einheit::adapters::fw {

/// The transport's request for the journal: f-confd's `journal` verb's
/// flags, answered with the verb's JSON. Not a command anybody types.
inline constexpr const char* kLogJournalWire = "log_journal";

/// The wire name of `log explore`, which never reaches the transport
/// from a shell (it is run here) and is refused there.
inline constexpr const char* kLogExploreWire = "log_explore";

/// The time grammar the CLI reads `since` and `until` with: the time
/// range picker's (adapters/fw/time_range.h), with the box's calendar
/// words (LogTimePoint).
auto DefaultLogTimeParser() -> TimePointParser;

/// The box's zone at `now`, seconds east of UTC.
auto BoxZoneOffset(int64_t now) -> int64_t;

/// What a log command needs of the world besides the shell.
struct LogCommandEnv {
  /// Reads `since` and `until`; empty is DefaultLogTimeParser().
  TimePointParser parse;
  /// The clock, seconds since the epoch; empty is the system's.
  std::function<int64_t()> now;
  /// The box's zone at a time; empty is BoxZone (the C library's).
  std::function<Zone(int64_t)> zone;
};

/// Runs `parsed` when it is `show log`, `logs` or `log explore`.
/// @returns Nothing for any other command; otherwise 0 when it ran, 1
///   when it was refused (the reason is printed).
auto RunLogCommand(einheit::cli::shell::Shell& s,
                   const einheit::cli::ParsedCommand& parsed,
                   const LogCommandEnv& env = {}) -> std::optional<int>;

/// The journal through a transport, as the shell's caller.
auto TransportJournal(einheit::cli::transport::Transport& tx,
                      const einheit::cli::auth::CallerIdentity& caller)
    -> JournalSource;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_LOG_COMMAND_H_
