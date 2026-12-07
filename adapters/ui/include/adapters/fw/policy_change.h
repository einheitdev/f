/// @file policy_change.h
/// @brief The one way the dashboard changes the policy.
///
/// Every change, from one rule in the builder to a rewrite in the
/// editor, goes through the same five steps, and this file is their
/// only implementation:
///
///   1. **Candidate.** A working copy of the policy file (and of its
///      tests), per user, in the dashboard's state directory. Never
///      the live file: a half-typed rule is nobody's policy.
///   2. **Check.** `fwl check` on the candidate. The compiler's own
///      message, with its line and column, is what is shown.
///   3. **Test.** `fwl test` with the candidate and the policy's
///      tests (`tests/*.pkt` beside the policy file).
///   4. **Apply, confirmed.** Only a candidate whose check passed and
///      whose tests did not fail. The dashboard takes the CLI's own
///      configure lock, puts the candidate in place of the policy
///      file, and asks `fd` for a confirmed reload (opcode 17) with
///      the window the user chose. From here it is `fd`'s timer.
///   5. **Confirm, or revert.** Confirm (opcode 18) keeps it. Revert
///      now, or the window running out, puts the previous bundle back
///      in the packet path and the previous text back in the file.
///
/// **Where it meets the CLI.** `einheit-f`'s candidate is the policy
/// file itself, edited under a durable lock (`configure` ... `commit`,
/// `show configure lock`). The dashboard's candidate is a copy, so
/// editing in the dashboard locks nothing; it takes that same lock for
/// as long as its change is unconfirmed, and `configure` is refused
/// meanwhile with the dashboard user as the holder. A candidate whose
/// base is no longer what is on the box (somebody used the CLI) is
/// not applied until it is rebased.
///
/// **Roles.** Operators and admins change things; a viewer is refused
/// here, in the one place every write passes, whatever a page showed.
///
/// **A record.** Each step is appended to `changes.jsonl` with who did
/// it and from where, and logged.
///
/// Nothing here opens a socket or starts a process itself: `fd`, the
/// compiler, the lock and the clock are handed in, so the whole state
/// machine runs in a unit test.

#ifndef INCLUDE_ADAPTERS_FW_POLICY_CHANGE_H_
#define INCLUDE_ADAPTERS_FW_POLICY_CHANGE_H_

#include <cstdint>
#include <expected>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/views.h"

namespace einheit::adapters::fw {

/// What a subprocess said.
struct ToolResult {
  int rc = -1;
  std::string out;
};

/// Who is asking.
struct Who {
  std::string user;
  /// `viewer`, `operator` or `admin`.
  std::string role;
  /// The address the request came from.
  std::string from;
};

/// Whether `role` may change anything.
auto MayChange(std::string_view role) -> bool;

/// The outside world, handed in.
struct ChangeDeps {
  /// Run a program and collect its output (stdout and stderr).
  std::function<ToolResult(const std::vector<std::string>& argv)> run;
  /// Ask fd: opcode and payload.
  std::function<FdAnswer(uint8_t opcode, const std::string& payload)> fd;
  /// Wall clock, seconds.
  std::function<int64_t()> now_s;
  /// Take the CLI's configure lock for `holder` under `session`, and
  /// record `before` (path to text) as what that session started
  /// from. Returns empty, or why not.
  std::function<std::string(
      const std::string& holder, const std::string& session,
      const std::vector<std::pair<std::string, std::string>>& before)>
      lock;
  /// Give the lock back.
  std::function<void(const std::string& session)> unlock;
  /// One line for the journal.
  std::function<void(const std::string& line)> log;
};

/// Where things are.
struct ChangeConfig {
  /// The dashboard's own state: candidates, the pending change, the
  /// change log.
  std::string state_dir = "/var/lib/f/ui";
  std::string fwl = "/usr/bin/fwl";
};

/// One line of a diff.
struct DiffRow {
  /// `ctx`, `add`, `del`, or `gap` for unchanged lines left out.
  std::string kind;
  int a = 0;
  int b = 0;
  std::string text;
};

/// A line diff of `a` against `b` with `context` unchanged lines kept
/// around each change.
auto DiffLines(std::string_view a, std::string_view b, int context = 3)
    -> std::vector<DiffRow>;

/// Say which rows of a diff are a line that moved: a removed line whose
/// text is added again elsewhere, and that addition. Sets `moved` on
/// every row (true for the pairs, false otherwise); blank lines are
/// never a move.
auto MarkMoves(nlohmann::json* rows) -> void;

/// `fwl check`'s output as diagnostics: `{line, col, severity, message,
/// suggestions: [...]}` per `error: L:C: ...` line. Lines that are not
/// one are kept as a diagnostic on line 0.
auto ParseDiagnostics(std::string_view output) -> nlohmann::json;

/// `fwl test`'s output: `{state: pass|fail|none|error, passed, total,
/// cases: [{file, name, pass, oracles: [{name, result, detail}]}],
/// raw}`.
auto ParseTestOutput(int rc, std::string_view output) -> nlohmann::json;

/// Hex SHA-256 of `text`.
auto Sha256Hex(std::string_view text) -> std::string;

/// The pipeline. Thread-safe.
class PolicyChanges {
 public:
  PolicyChanges(ChangeConfig cfg, ChangeDeps deps);
  ~PolicyChanges();
  PolicyChanges(const PolicyChanges&) = delete;
  auto operator=(const PolicyChanges&) -> PolicyChanges& = delete;

  /// Name the live policy file (fd's watch source). Tests live in
  /// `tests/` beside it.
  auto SetSource(const std::string& path) -> void;
  auto Source() const -> std::string;

  /// Why the dashboard cannot change the policy at all on this box
  /// (it may not write the file, or does not know which file), or
  /// empty.
  auto Unwritable() const -> std::string;

  /// The policy file as it is on disk: what is loaded, unless somebody
  /// edited the file and has not reloaded.
  auto Live() const -> std::string;

  /// The policy text `user` is looking at: their candidate, or the
  /// live file when they have none.
  auto Text(const std::string& user) const -> std::string;

  /// A candidate's state: `{exists, dirty, stale, base_sha, text,
  /// edits: [...], tests: [{name, text}]}`.
  auto Candidate(const std::string& user) const -> nlohmann::json;

  /// Put `text` in `who`'s candidate, creating it from the live file
  /// first. `what` is one line for the candidate's list of edits.
  auto Save(const Who& who, const std::string& text,
            const std::string& what) -> std::expected<void, std::string>;

  /// Put a test file (`<name>.pkt`) in the candidate; empty text
  /// removes it.
  auto SaveTest(const Who& who, const std::string& name,
                const std::string& text)
      -> std::expected<void, std::string>;

  /// Throw the candidate away.
  auto Discard(const Who& who) -> std::expected<void, std::string>;

  /// Make the live file as it is now the candidate's base, keeping the
  /// candidate's text: after somebody changed the policy elsewhere.
  auto Rebase(const Who& who) -> std::expected<void, std::string>;

  /// Diff of the live policy against the candidate.
  auto Diff(const std::string& user) const -> nlohmann::json;

  /// `fwl check` on arbitrary text (the editor, as it is typed).
  auto CheckText(const std::string& text) const -> nlohmann::json;

  /// `fwl check` on the candidate.
  auto Check(const std::string& user) const -> nlohmann::json;

  /// `fwl test` with the candidate and its tests.
  auto Test(const std::string& user) const -> nlohmann::json;

  /// Everything the review page shows, and whether Apply is offered:
  /// `{candidate, diff, check, test, can_apply, why_not, pending}`.
  auto Review(const Who& who) const -> nlohmann::json;

  /// Apply `who`'s candidate, confirmed, with a window of `minutes`.
  /// @param baseline What the box measured just before, for the
  ///   change page's "since apply".
  /// @returns The pending change, or why nothing was applied.
  auto Apply(const Who& who, int minutes, const nlohmann::json& baseline)
      -> std::expected<nlohmann::json, std::string>;

  /// Keep the pending change.
  auto Confirm(const Who& who) -> std::expected<nlohmann::json, std::string>;

  /// Put the previous policy back now.
  auto Revert(const Who& who) -> std::expected<nlohmann::json, std::string>;

  /// Start the window again with `minutes`.
  auto Extend(const Who& who, int minutes)
      -> std::expected<nlohmann::json, std::string>;

  /// The pending change, or null.
  auto Pending() const -> nlohmann::json;

  /// Called with every status the sampler reads: notices a window
  /// that ran out (and puts the file back), and a confirm done on the
  /// CLI.
  ///
  /// `asked_s` is when fd was asked for `status` (0: just now). fd
  /// answers one request at a time, and a reload of a large policy
  /// takes seconds: a status asked for before an apply and looked at
  /// after it says "nothing is waiting" about the box as it was. Only
  /// a status asked for after the apply ends a change.
  auto Tick(const nlohmann::json& status, int64_t asked_s = 0) -> void;

  /// Note an action that is not a policy change but belongs in the
  /// record (a ban lifted).
  auto Record(const Who& who, const std::string& action,
              const std::string& summary) -> void;

  /// The newest `n` entries of the change log, newest first.
  auto Log(size_t n) const -> nlohmann::json;

  /// One change by id, with its diff and results, or null.
  auto Change(const std::string& id) const -> nlohmann::json;

 private:
  auto NotOwner() const -> std::string;
  /// Take the state directory's lock if its holder has gone.
  auto TryOwn() -> bool;
  /// Take up a change the previous owner left unconfirmed.
  auto Adopt() -> void;
  auto UserDir(const std::string& user) const -> std::string;
  auto LiveText() const -> std::string;
  auto LiveTests() const
      -> std::vector<std::pair<std::string, std::string>>;
  auto CandidateTests(const std::string& user) const
      -> std::vector<std::pair<std::string, std::string>>;
  auto HasCandidate(const std::string& user) const -> bool;
  auto EnsureCandidate(const std::string& user) -> bool;
  auto RunCheck(const std::string& text) const -> nlohmann::json;
  auto RunTest(const std::string& text,
               const std::vector<std::pair<std::string, std::string>>&
                   tests) const -> nlohmann::json;
  auto DiffJson(const std::string& a, const std::string& b) const
      -> nlohmann::json;
  auto Append(const nlohmann::json& entry) -> void;
  auto SaveChange(const nlohmann::json& change) -> void;
  auto LoadPending() const -> nlohmann::json;
  auto StorePending(const nlohmann::json& pending) -> void;
  auto RestoreLive(const nlohmann::json& pending) -> bool;
  auto Finish(nlohmann::json pending, const std::string& state,
              const Who& who, const std::string& note) -> nlohmann::json;
  auto Note(const Who& who, const std::string& action,
            const std::string& summary, const std::string& id) -> void;

  ChangeConfig cfg_;
  ChangeDeps deps_;
  mutable std::mutex mu_;
  std::string source_;
  /// The state directory's lock, held for this object's life.
  int lock_fd_ = -1;
  /// False when another process holds it: this one only reads.
  bool owner_ = true;
};

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_POLICY_CHANGE_H_
