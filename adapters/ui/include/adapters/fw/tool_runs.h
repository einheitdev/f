/// @file tool_runs.h
/// @brief Runs of a network tool, streamed to the page as they print.
///
/// A run is one or more programs started one after the other
/// (`ToolPlan`, decided by `PlanTool` in tool_plans.h from a form, never
/// from a command line). Each line a program prints is kept with a
/// sequence number in the run's scrollback and handed to everybody who
/// is attached to the run, as it arrives; what a tool's parser makes of
/// the line (a reply's round trip, a hop, a port) goes the same way, as
/// an event. A page that lost its socket attaches again from the last
/// number it saw and is given what it missed, or told that the
/// scrollback no longer holds it.
///
/// What keeps a run from being more than it says:
///
/// - **No shell.** Every step is an argument vector and the full path
///   of a program from a fixed list of directories, started with
///   `posix_spawn` (not `posix_spawnp`): no search, an environment of
///   three fixed variables, nothing on standard input, its own process
///   group so that a stop ends whatever it started.
/// - **Caps.** A deadline for the whole run, a cap on what it may
///   print (past it the run is ended and says so), a cap on one line,
///   and a scrollback of a bounded number of lines.
/// - **Rate.** A few runs at a time for the box, one per user, and a
///   pause between two runs of one user.
/// - **Owner only.** A run is read, attached to and stopped by the
///   user who started it, and nobody else.
/// - **History.** A finished run is written to the console's state
///   directory, one file per run, and kept for a bounded number of
///   runs per user and a bounded age.
///
/// The parsers and the plans are pure functions and are tested as
/// such; the runner is tested with programs that only print and sleep.

#ifndef INCLUDE_ADAPTERS_FW_TOOL_RUNS_H_
#define INCLUDE_ADAPTERS_FW_TOOL_RUNS_H_

#include <chrono>
#include <cstdint>
#include <deque>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace einheit::adapters::fw {

/// One program of a run.
struct ToolStep {
  /// The argument vector; argv[0] is the program's name.
  std::vector<std::string> argv;
  /// Its full path, from `FindToolProgram`.
  std::string program;
  /// What this step is about, for the page: "box", "1.1.1.1".
  std::string label;
};

/// What a run will do, decided before anything starts.
struct ToolPlan {
  /// `ping`, `trace`, `dns`, `scan`, `http`, `neighbour`.
  std::string tool;
  /// The address, name, prefix or URL the run is about.
  std::string target;
  /// Started one after the other.
  std::vector<ToolStep> steps;
  /// Seconds for the whole run, after which it is ended.
  int deadline_s = 30;
  /// A scan of an address outside the box's own networks, which the
  /// user confirmed.
  bool outside = false;
  /// The form as it was understood, for the history and a re-run.
  nlohmann::json params = nlohmann::json::object();
  /// Every step's argument vector, joined: what the page shows.
  std::string words;
  /// The longest line kept whole, or 0 for the runner's own cap: a
  /// tool that prints one long document per line (curl's JSON) says
  /// so here.
  std::size_t most_line = 0;
};

/// Turns what one run printed into events for the page.
class ToolParser {
 public:
  virtual ~ToolParser() = default;
  /// One line a step printed, without its end of line.
  /// @param step Index of the step.
  /// @param err True for standard error.
  /// @param line The line.
  /// @returns Zero or more events.
  virtual auto Line(int step, bool err, std::string_view line)
      -> std::vector<nlohmann::json> = 0;
  /// A step ended.
  /// @param step Index of the step.
  /// @param status Its exit status, or -1 when it was ended by a
  ///     signal or never started.
  /// @returns Zero or more events.
  virtual auto End(int step, int status) -> std::vector<nlohmann::json> {
    (void)step;
    (void)status;
    return {};
  }
};

/// Makes the parser for a plan, or null for raw lines only.
using ToolParserFactory =
    std::function<std::unique_ptr<ToolParser>(const ToolPlan&)>;

/// The runner's limits.
struct ToolLimits {
  /// Lines kept in a run's scrollback; older ones are dropped.
  std::size_t most_lines = 5000;
  /// Bytes a run may print; past it the run is ended.
  std::size_t most_bytes = 1024 * 1024;
  /// One line's most bytes; the rest of it is cut.
  std::size_t most_line = 2000;
  /// Runs going at once on the box.
  int most_running = 2;
  /// Runs going at once for one user.
  int most_running_user = 1;
  /// Between two runs of one user.
  std::chrono::milliseconds pause{3000};
  /// Finished runs kept per user.
  std::size_t history_runs = 40;
  /// The oldest finished run kept.
  std::chrono::seconds history_age{30 * 24 * 3600};
  /// Lines of a finished run written to its history file.
  std::size_t history_lines = 3000;
};

/// Who started a run.
struct ToolCaller {
  std::string user;
  std::string role;
  std::string from;
};

/// One entry of a run's scrollback.
struct ToolEntry {
  /// From 1, without gaps, per run.
  std::uint64_t seq = 0;
  /// `out`, `err`, `event` or `note` (the runner's own words).
  std::string kind;
  /// Which step.
  int step = 0;
  /// The line, for out, err and note.
  std::string text;
  /// The event, for event.
  nlohmann::json event;
};

/// The message a page is sent for an entry.
/// @param id The run.
/// @param e The entry.
/// @returns `{type: "line"|"event"|"note", id, seq, ...}`.
auto ToolEntryMessage(const std::string& id, const ToolEntry& e)
    -> nlohmann::json;

/// What a program printed, made into text a page may show: control
/// characters but tab become `?`, and invalid UTF-8 becomes `?`.
/// @param bytes What was read.
/// @returns Text.
auto ToolText(std::string_view bytes) -> std::string;

/// The full path of a tool's program, from the fixed list of
/// directories, or empty. A name with a slash in it is never found.
/// @param name The program's name.
/// @returns Its path, or empty.
auto FindToolProgram(const std::string& name) -> std::string;

/// Runs, their scrollback, who is attached, and the history.
class ToolRuns {
 public:
  /// Where an attached page's messages go. Called with the run's lock
  /// held, from any thread: it must not block and must not call back
  /// into this object.
  using Sink = std::function<void(const nlohmann::json& msg)>;
  /// Wall clock, seconds since the epoch.
  using Now = std::function<std::int64_t()>;

  /// @param limits The caps.
  /// @param history_dir Where finished runs are written; empty for
  ///     none.
  /// @param parsers Makes each run's parser; may be empty.
  /// @param now Wall clock; empty for the system's.
  ToolRuns(ToolLimits limits, std::string history_dir,
           ToolParserFactory parsers, Now now = {});
  ~ToolRuns();

  ToolRuns(const ToolRuns&) = delete;
  auto operator=(const ToolRuns&) -> ToolRuns& = delete;

  /// Start a run, or say why not (busy, too soon, nothing to run).
  /// @param plan What to run; every step's program must be a full path.
  /// @param who Who asked.
  /// @returns The run's id.
  auto Start(const ToolPlan& plan, const ToolCaller& who)
      -> std::expected<std::string, std::string>;

  /// Why a run of `user` may not start now, or empty: a dry check of
  /// what Start checks, for a page that wants to say so before asking.
  /// @param user Who.
  /// @returns A sentence, or empty.
  auto Refusal(const std::string& user) -> std::string;

  /// Ask a run of `user` to end. False when it is not theirs, not
  /// known or already over.
  auto Stop(const std::string& id, const std::string& user) -> bool;

  /// Attach a page to a run of `user`: it is sent every entry from
  /// `from` on that the scrollback still holds (a `gap` message first
  /// when it no longer holds `from`), then each new one as it comes,
  /// and a `state` message whenever the run's state changes,
  /// including at once. A finished run that only the history holds is
  /// sent from its file, and the page stays attached to nothing.
  /// @returns A handle for Detach, or why not.
  auto Attach(const std::string& id, const std::string& user,
              std::uint64_t from, Sink sink)
      -> std::expected<std::uint64_t, std::string>;

  /// Stop sending to an attached page. Safe with a handle that is
  /// already detached; once it returns, the sink is not called again.
  auto Detach(std::uint64_t handle) -> void;

  /// A run as one document: its state and its entries from `from`.
  /// @returns `{ok, run: {...}, entries: [...]}` or `{ok: false,
  ///     error}`.
  auto Snapshot(const std::string& id, const std::string& user,
                std::uint64_t from) -> nlohmann::json;

  /// `user`'s runs, newest first: those going and those kept.
  auto History(const std::string& user) -> nlohmann::json;

  /// How many runs are going now.
  auto Running() -> int;

  /// Read the history directory: what is kept, after dropping what is
  /// past the limits. Called once at start.
  auto Load() -> void;

 private:
  struct Run;
  struct Attached {
    std::string run;
    Sink sink;
  };

  auto Reader(std::shared_ptr<Run> run) -> void;
  auto Append(Run& run, ToolEntry e) -> void;
  auto SetState(Run& run, const std::string& state,
                const std::string& note) -> void;
  auto Persist(const Run& run) -> void;
  auto Prune() -> void;
  auto Find(const std::string& id) -> std::shared_ptr<Run>;
  auto HeaderOf(const Run& run) const -> nlohmann::json;
  auto ReadKept(const std::string& id) -> nlohmann::json;

  ToolLimits limits_;
  std::string dir_;
  ToolParserFactory parsers_;
  Now now_;
  std::mutex mu_;
  std::map<std::string, std::shared_ptr<Run>> live_;
  /// Finished runs kept on disk: id to header.
  std::map<std::string, nlohmann::json> kept_;
  std::map<std::string, std::chrono::steady_clock::time_point> last_;
  std::map<std::uint64_t, std::shared_ptr<Run>> handles_;
  std::uint64_t next_handle_ = 1;
};

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_TOOL_RUNS_H_
