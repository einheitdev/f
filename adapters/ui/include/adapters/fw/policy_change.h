/// @file policy_change.h
/// @brief The one way the dashboard changes the policy.
///
/// Every change, from one rule in the builder to a rewrite in the
/// editor, goes through the same five steps, and this file is their
/// only implementation:
///
///   1. **Candidate.** A working copy of the policy (and of its tests),
///      per user, in the dashboard's state directory. Never the live
///      files: a half-typed rule is nobody's policy.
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
///      now (opcode 32), or the window running out, puts the previous
///      bundle back in the packet path and the previous text back in
///      the file; both are `fd`'s to do, with the text it was handed
///      at the apply. Extend (opcode 33) moves the deadline.
///
/// **One pending change per box.** The window is `fd`'s, and `fd` says
/// whose it is. A change `einheit-f commit confirmed` opened is taken
/// up here as the pending change (`foreign: true`) and confirmed,
/// reverted or extended from the page; one opened here is named, with
/// its author, by `einheit-f show status` and ended there the same
/// way.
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
/// **A policy in several files.** The policy may be one file
/// (`rules.fw`) or a policy directory (`main.fw`, `zones/<zone>.fw`,
/// f/policy/files.h). A candidate has the files of the policy it was
/// taken from: an edit of one file (the editor's tabs) changes that
/// file, and an edit of the whole text (the builder, a table, a zone)
/// goes back into the files it came from (`f::policy::MapEdit`), so a
/// zone's rule lands in its zone's file. `Split` and `Join` change the
/// candidate's form; the apply then switches fd's policy source with
/// it, as one change, through review and confirm like any other.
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
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/rotating_log.h"
#include "adapters/fw/policy_check.h"
#include "adapters/fw/views.h"
#include "f/policy/files.h"
#include "f/sysconfig/change_rules.h"

namespace einheit::adapters::fw {

/// Who is asking.
struct Who {
  std::string user;
  /// `viewer`, `operator` or `admin`.
  std::string role;
  /// The address the request came from.
  std::string from;
};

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
  /// The box's change rules (f/sysconfig/change_rules.h), read again
  /// for every review and every apply.
  std::string change_rules = ::f::sysconfig::kChangeRulesPath;
  /// How large the change log grows before it is rotated, and how many
  /// compressed generations are kept (logging.retention), read at
  /// every entry. Unset: 4 MiB and 5.
  std::function<RotationLimits()> log_limits;
};

/// What an Apply was asked with: the window, and what the box's
/// change rules may want to hear.
struct ApplyAsk {
  /// The confirm window; 0 is the rules' default.
  int minutes = 0;
  /// The box under the diff was ticked: whoever applies has read it.
  bool ack = false;
  /// What the change is for.
  std::string comment;
  /// Apply although the tests fail, and why.
  bool override_tests = false;
  std::string reason;
};

/// The pipeline. Thread-safe.
class PolicyChanges {
 public:
  PolicyChanges(ChangeConfig cfg, ChangeDeps deps);
  ~PolicyChanges();
  PolicyChanges(const PolicyChanges&) = delete;
  auto operator=(const PolicyChanges&) -> PolicyChanges& = delete;

  /// Name the live policy (fd's watch source): a file, or a policy
  /// directory. Tests live in `tests/` beside it.
  auto SetSource(const std::string& path) -> void;
  auto Source() const -> std::string;

  /// The live policy's files: a directory's in their order, or the one
  /// file as one entry named by its file name.
  auto LiveFiles() const -> ::f::policy::PolicyFiles;

  /// The policy files `user` is looking at: their candidate's, or the
  /// live ones.
  auto Files(const std::string& user) const -> ::f::policy::PolicyFiles;

  /// Whether `user`'s candidate (or the live policy, when they have
  /// none) is a policy directory.
  auto IsDirectory(const std::string& user) const -> bool;

  /// Put `text` in file `name` of `who`'s candidate (a policy
  /// directory's), creating the candidate first. Empty text removes a
  /// file. When `main.fw` imports its files, a new file is imported by
  /// a line at the end of `main.fw` and a removed one loses its line.
  auto SaveFile(const Who& who, const std::string& name,
                const std::string& text, const std::string& what)
      -> std::expected<void, std::string>;

  /// A file of `who`'s candidate (a policy directory's) made, renamed
  /// or taken away, `main.fw`'s import lines kept in step in the same
  /// edit (f/policy/files.h `AddFile`, `RenameFile`, `RemoveFile`).
  /// `op` is "add" (`name`, holding `text`), "rename" (`name` to `to`)
  /// or "remove" (`name`).
  auto FileOp(const Who& who, const std::string& op, const std::string& name,
              const std::string& to, const std::string& text)
      -> std::expected<void, std::string>;

  /// Put `files`, a policy directory's, in `who`'s candidate in place
  /// of all it has (a backup put back).
  auto SaveAll(const Who& who, const ::f::policy::PolicyFiles& files,
               const std::string& what) -> std::expected<void, std::string>;

  /// Make `who`'s candidate the policy directory of its text (`fwl
  /// split`), or the one file of its files (`Join`). The policy is the
  /// same text; applying it switches fd's policy source.
  auto Split(const Who& who) -> std::expected<void, std::string>;
  auto Join(const Who& who) -> std::expected<void, std::string>;

  /// `fwl check` on a policy directory's files.
  auto CheckFiles(const ::f::policy::PolicyFiles& files) const
      -> nlohmann::json;

  /// Why the dashboard cannot change the policy at all on this box
  /// (it may not write the file, or does not know which file), or
  /// empty.
  auto Unwritable() const -> std::string;

  /// The policy file as it is on disk: what is loaded, unless somebody
  /// edited the file and has not reloaded.
  auto Live() const -> std::string;

  /// The policy text `user` is looking at: their candidate, or the
  /// live file when they have none. A policy directory's is its files
  /// assembled, as the compiler reads them.
  auto Text(const std::string& user) const -> std::string;

  /// A candidate's state: `{exists, dirty, stale, base_sha, text,
  /// edits: [...], tests: [{name, text}], form, files: [{name, text,
  /// base, changed}], switch_to}`. `form` is `file` or `directory`;
  /// `switch_to` the policy source an apply switches to, or empty.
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

  /// Diff of the live policy against the candidate: the whole text's
  /// rows, and `files`, one diff per file (`{name, state: added |
  /// removed | changed | same, added, removed, diff}`), and `reshaped`
  /// when only the form changes.
  auto Diff(const std::string& user) const -> nlohmann::json;

  /// The policy's tests against `user`'s candidate's, one diff per
  /// test as `Diff` lists the files: `[{name, state, added, removed,
  /// diff}]`, the tests of either side by name.
  auto TestDiffs(const std::string& user) const -> nlohmann::json;

  /// The text of the live policy's test `name` (`<name>.pkt`), or
  /// nothing when the policy has no such test.
  auto LiveTestText(const std::string& name) const
      -> std::optional<std::string>;

  /// `fwl check` on arbitrary text (the editor, as it is typed).
  auto CheckText(const std::string& text) const -> nlohmann::json;

  /// `fwl check` on the candidate.
  auto Check(const std::string& user) const -> nlohmann::json;

  /// `fwl interpret` on a copy of the live policy (what fd runs, a file
  /// or a directory) and the `.pkt` case `case_text`, `args` after
  /// them; with the text it ran on (the files assembled) and where each
  /// file is in it, for `ParseVerdict`.
  struct Interpreted {
    ToolResult result;
    std::string text;
    std::vector<::f::policy::Segment> segments;
  };
  auto InterpretLive(const std::string& case_text,
                     const std::vector<std::string>& args) const
      -> Interpreted;

  /// Run a program as the pipeline runs its tools (`ip route get`).
  auto RunTool(const std::vector<std::string>& argv) const -> ToolResult;

  /// `fwl test` with the candidate and its tests.
  auto Test(const std::string& user) const -> nlohmann::json;

  /// The box's change rules, read now.
  auto Rules() const -> ::f::sysconfig::ChangeRulesDoc;

  /// Everything the review page shows, and whether Apply is offered:
  /// `{candidate, diff, check, test, can_apply, why_not, pending,
  /// rules: {review, tests, ...}, windows: [{minutes, label,
  /// selected}], needs: {ack, comment, reason}}`. `needs` is what the
  /// change rules want said with this apply: `can_apply` is true when
  /// nothing but those stands in the way.
  auto Review(const Who& who) const -> nlohmann::json;

  /// Remember that `who` was shown the diff of their candidate as it
  /// is now. The change rule `review` asks for this and for the tick
  /// under the diff; an edit after it makes it void.
  auto MarkReviewed(const Who& who) -> void;

  /// Whether `who` was shown the diff of the candidate as it is now.
  auto WasReviewed(const std::string& user) const -> bool;

  /// Apply `who`'s candidate, confirmed.
  /// @param ask The window, and what the change rules want to hear.
  /// @param baseline What the box measured just before, for the
  ///   change page's "since apply".
  /// @returns The pending change, or why nothing was applied.
  auto Apply(const Who& who, const ApplyAsk& ask,
             const nlohmann::json& baseline)
      -> std::expected<nlohmann::json, std::string>;

  /// The same with nothing said but a window of `minutes`, which has
  /// to be 1 to 1440.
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
  auto LiveFilesLocked() const -> ::f::policy::PolicyFiles;
  auto LiveIsDirectory() const -> bool;
  auto CandFiles(const std::string& user) const -> ::f::policy::PolicyFiles;
  auto BaseFiles(const std::string& user) const -> ::f::policy::PolicyFiles;
  auto CandIsDirectory(const std::string& user) const -> bool;
  auto WriteFiles(const std::string& user, const std::string& which,
                  const ::f::policy::PolicyFiles& files, bool directory)
      -> bool;
  auto RunCheckFiles(const ::f::policy::PolicyFiles& files) const
      -> nlohmann::json;
  /// Where the policy is: the directory holding the source.
  auto Root() const -> std::string;
  auto LiveTests() const
      -> std::vector<std::pair<std::string, std::string>>;
  auto CandidateTests(const std::string& user) const
      -> std::vector<std::pair<std::string, std::string>>;
  auto HasCandidate(const std::string& user) const -> bool;
  auto EnsureCandidate(const std::string& user) -> bool;
  auto Tools() const -> PolicyTools;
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
  auto Finish(nlohmann::json pending, const std::string& state,
              const Who& who, const std::string& note) -> nlohmann::json;
  auto Note(const Who& who, const std::string& action,
            const std::string& summary, const std::string& id) -> void;

  ChangeConfig cfg_;
  ChangeDeps deps_;
  // changes.jsonl, rotated at a size into gzip generations.
  RotatingLog log_;
  /// A digest of `user`'s candidate: its text and its tests.
  auto CandidateDigest(const std::string& user) const -> std::string;

  mutable std::mutex mu_;
  /// By user: the candidate digest whose diff they were last shown.
  std::map<std::string, std::string> reviewed_;
  std::string source_;
  /// The state directory's lock, held for this object's life.
  int lock_fd_ = -1;
  /// False when another process holds it: this one only reads.
  bool owner_ = true;
};

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_POLICY_CHANGE_H_
