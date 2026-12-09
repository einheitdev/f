/// @file log_command.h
/// @brief `show log`, `logs` and `log explore` at the shell: the pure
/// parts (log_view.h, log_explorer.h) joined to the terminal, the
/// transport and the clock.
///
/// `follow` and `log explore` are run here, in the shell's process,
/// and not as a request that comes back to be rendered: they do not
/// come back until they are ended. Their lines come through the
/// transport's `log_journal` request, which asks f-confd's `journal`
/// verb (transport.cc). A plain `show log` is a request like any
/// other, so that a pipe after it (`| grep`, `| tail`) sees its lines;
/// the adapter draws it (RenderShowLog).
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

/// Runs `parsed` when it is `show log ... follow`, `logs ... follow` or
/// `log explore`.
/// @returns Nothing for any other command (a plain `show log`
///   included, and one whose arguments do not parse, which the
///   transport refuses with the reason); otherwise 0 when it ran, 1
///   when it was refused (the reason is printed).
auto RunLogCommand(einheit::cli::shell::Shell& s,
                   const einheit::cli::ParsedCommand& parsed,
                   const LogCommandEnv& env = {}) -> std::optional<int>;

/// Why `parsed` cannot be put through a pipe, or nothing: `show log
/// ... follow` never ends, and a pipe shows what it caught when the
/// command has. `grep <text>` in the command itself filters a follow.
auto LogPipeRefusal(const einheit::cli::ParsedCommand& parsed)
    -> std::optional<std::string>;

/// The journal through a transport, as the shell's caller.
auto TransportJournal(einheit::cli::transport::Transport& tx,
                      const einheit::cli::auth::CallerIdentity& caller)
    -> JournalSource;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_LOG_COMMAND_H_
