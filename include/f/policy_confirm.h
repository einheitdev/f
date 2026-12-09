/// @file policy_confirm.h
/// @brief The confirm window of a policy change: who opened it, what
/// goes back if nobody confirms, and the four things that can be done
/// to it.
///
/// A confirmed reload used to be a version to go back to and a
/// deadline, and everything else about the change lived in whichever
/// client made it: the console kept the author and the previous text
/// in its own state directory and put the file back itself when it
/// noticed the window had run out; the CLI kept nothing, so after a
/// revert the policy file still held the text the box had just
/// rejected. Two clients on one box could not see each other's change,
/// and "revert now" was three requests a client had to get right.
///
/// The window is `fd`'s, so the record is `fd`'s too:
///
///  - **Apply** (`Cmd::kReloadProgConfirmed`) says who, from where and
///    what for, and may carry the new source text itself, which `fd`
///    writes, having kept what was there.
///  - **Confirm** (`Cmd::kConfirmProg`) keeps it.
///  - **Revert now** (`Cmd::kRevertProg`) puts the previous bundle in
///    the packet path and the previous text in the files, at once.
///  - **Extend** (`Cmd::kExtendConfirm`) moves the deadline, without
///    compiling anything.
///  - **The deadline** does what revert now does.
///
/// `GetStatus` reports the open window with its author, so any client
/// can name it and end it.
///
/// Everything that touches the outside (the compiler, the kernel, the
/// files, the clock) is handed in, so the whole state machine runs in
/// a unit test with no bundle and no root.

#ifndef INCLUDE_F_POLICY_CONFIRM_H_
#define INCLUDE_F_POLICY_CONFIRM_H_

#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/sysconfig/change_rules.h"

namespace f {

/// The shortest and longest confirm window, in minutes. Under a
/// minute cannot be confirmed by a person; over a day is a forgotten
/// timer.
inline constexpr int kMinConfirmMinutes = 1;
inline constexpr int kMaxConfirmMinutes = 1440;

/// One source file as it was before a change: its text, or nothing
/// when the change created it (so going back removes it).
using SourceSnapshot =
    std::vector<std::pair<std::string, std::optional<std::string>>>;

/// A policy reload waiting to be confirmed.
///
/// `apply system` has had commit-confirmed since the beginning and
/// `reload firewall` had not, which was backwards. The policy is the
/// change most likely to lock an operator out of the box.
/// `bundle.on_load_failure` covers a bundle the KERNEL rejects; it
/// does nothing for one the kernel accepts and that drops the
/// management traffic, because from the box's point of view that
/// reload succeeded.
struct PolicyConfirm {
  bool armed = false;
  /// The bundle version to go back to. Held from the moment the
  /// window opens, and NOT updated by a further reload inside it:
  /// the way back is the last policy someone confirmed, not the
  /// most recent unconfirmed one.
  std::string revert_to;
  /// What is running while the window is open.
  std::string pending;
  /// Wall-clock second the window closes.
  std::int64_t deadline_s = 0;
  std::int64_t window_s = 0;
  /// Wall-clock second the change went live.
  std::int64_t applied_s = 0;
  /// Who applied it, as the client named them (`alice`), and from
  /// where (`cli`, `console 10.9.0.2`). Empty for a client that does
  /// not say: an older `einheit-f`, or `fctl`.
  std::string who;
  std::string from;
  /// One line saying what the change is.
  std::string summary;
  /// The client's own name for the change, so it can recognise it.
  std::string id;
  /// What whoever applied it said it is for, and why it was applied
  /// although its tests fail. Empty when nothing was said.
  std::string comment;
  std::string override_reason;
  /// The source files as they were when the window opened. Put back
  /// on a revert. Like `revert_to`, an entry is never replaced by a
  /// later apply inside the same window.
  SourceSnapshot restore;
  /// The policy source (fd.yaml `watch.source`) to go back to when the
  /// change switched it (one file to a policy directory, or back);
  /// empty when it did not.
  std::string restore_source;
};

/// How the last window ended, for a client that was not the one to
/// end it.
struct ConfirmOutcome {
  /// `confirmed`, `reverted` (somebody asked) or `expired`. Empty
  /// when no window has ended since this daemon started.
  std::string state;
  std::string id;
  std::string who;
  std::string summary;
  /// What whoever applied it said it is for (the configuration's
  /// history uses it as its commit's message).
  std::string comment;
  /// Who ended it; `fd` for the deadline.
  std::string ended_by;
  std::int64_t ended_s = 0;
  /// Why the source files could not all be put back, or empty.
  std::string note;
};

/// What a confirmed apply asks for.
struct ConfirmRequest {
  int minutes = 0;
  std::string who;
  std::string from;
  std::string summary;
  std::string id;
  /// Source files to write before compiling: path and text.
  std::vector<std::pair<std::string, std::string>> files;
  /// Source files to remove before compiling.
  std::vector<std::string> remove;
  /// What the client says the files were before it changed them
  /// itself (a CLI session edits the files in place): path and text,
  /// or nothing for a file that did not exist.
  SourceSnapshot before;
  /// What the client says the change went through (`"evidence"`) and
  /// what it is for (`"comment"`): held against the box's change
  /// rules before anything is written. A client that says nothing has
  /// reviewed nothing and tested nothing.
  sysconfig::ChangeFacts facts;
  /// The policy source from now on, when the change switches it: the
  /// policy directory `<root>/policy` (a split) or a file
  /// `<root>/<name>.fw` (a join). Empty: the source stays what it is.
  std::string source;
};

/// Read the payload of `Cmd::kReloadProgConfirmed`.
///
/// Two forms. A bare number of minutes is what every client before
/// 0.17 sends and still means what it meant. A JSON object is
/// `{"minutes": N, "who": "", "from": "", "summary": "", "id": "",
/// "files": {"<path>": "<text>"}, "remove": ["<path>"], "before":
/// {"<path>": "<text>" | null}, "comment": "", "evidence": {"reviewed":
/// false, "tests": "pass", "override_tests": false, "reason": ""},
/// "source": "<path>"}` with everything but `minutes` optional.
auto ParseConfirmRequest(std::string_view payload)
    -> std::expected<ConfirmRequest, std::string>;

/// What an apply with no window says (`Cmd::kReloadProg`): nothing,
/// which is what every client before 0.18 sends, or `{"who": "",
/// "comment": "", "evidence": {...}}`.
auto ParsePlainRequest(std::string_view payload) -> sysconfig::ChangeFacts;
/// Whether a `Cmd::kReloadProg` payload says the reload puts back what
/// ran before (`{"restore": true}`): a client that applied a change,
/// found it could not be given a confirm window, and wrote the
/// previous files back. That is a way out of a change, not a change,
/// and like `confirm` and `rollback now` it is not held to the change
/// rules: a rule that refused it would leave the box running what
/// nobody may confirm.
auto IsRestoreRequest(std::string_view payload) -> bool;
/// Minutes and the caller of `Cmd::kExtendConfirm`: a bare number, or
/// `{"minutes": N, "who": ""}`.
auto ParseExtendRequest(std::string_view payload)
    -> std::expected<std::pair<int, std::string>, std::string>;

/// The caller of a request whose payload is empty or `{"who": ""}`
/// (`Cmd::kConfirmProg`, `Cmd::kRevertProg`).
auto ParseWho(std::string_view payload) -> std::string;

/// Whether `path` is a file of the policy rooted at `source_root`
/// (the directory holding the policy source: `/etc/f` for
/// `/etc/f/rules.fw` and for `/etc/f/policy/`) that `fd` may write for
/// a client: an absolute path with no `.` or `..` in it, and one of
///
///  - a `.fw` file directly in the root (the one-file policy);
///  - `<root>/<policy_dir>/<name>`, `<name>` being `main.fw` or a path
///    a file of a policy directory may have (`servers/web.fw`, the
///    rules of `PathError` in f/policy/files.h): no hidden file, no other
///    extension, at most seven directories deep;
///  - a `.pkt` file in `<root>/tests/`.
///
/// Whoever reaches the control socket can already load any policy, so
/// this is not what keeps an attacker out. It is what keeps a client's
/// bug, or a hand-made request, from turning "apply this policy" into
/// "write this file anywhere as root".
auto IsPolicySourcePath(std::string_view source_root,
                        std::string_view path,
                        std::string_view policy_dir = "policy") -> bool;

/// Whether `source` may be the policy source of a box rooted at
/// `source_root`: a `.fw` file directly in it, or its policy directory
/// `<root>/<policy_dir>`.
auto IsPolicySourceRoot(std::string_view source_root,
                        std::string_view source,
                        std::string_view policy_dir = "policy") -> bool;

/// Whether `path`, a path `IsPolicySourcePath` takes, stays where it
/// says when the links on disk are followed: a file of the policy
/// directory in it, any other in the root. A directory or file of the
/// policy directory that is a link out of it would turn a write of a
/// policy file into a write somewhere else.
auto PolicyPathStaysInside(std::string_view source_root,
                           std::string_view path,
                           std::string_view policy_dir = "policy") -> bool;

/// What a successful reload reports.
struct ConfirmReload {
  /// The bundle directory now current.
  std::string version;
  bool program_updated = false;
};

/// The outside world.
struct ConfirmDeps {
  /// Compile the source and swap it in. On failure, the reply for the
  /// client as JSON text (`ReloadErrorReply`).
  std::function<std::expected<ConfirmReload, std::string>()> reload;
  /// Put an already-compiled bundle back (`RevertPolicy`).
  std::function<std::expected<void, std::string>(const std::string&)>
      revert;
  /// The bundle `current` names, or empty.
  std::function<std::string()> current_version;
  std::function<std::int64_t()> now_s;
  /// The directory the policy source is in, or empty when this daemon
  /// has no source configured.
  std::string source_root;
  /// The name of the policy directory in it (`policy`).
  std::string policy_dir = "policy";
  /// The policy source now (fd.yaml `watch.source`).
  std::string source;
  /// Make `path` the policy source: the watcher, the reload and
  /// fd.yaml. Empty on success, or why not.
  std::function<std::string(const std::string&)> set_source;
  /// A file's text, or nothing when it does not exist.
  std::function<std::optional<std::string>(const std::string&)> read_file;
  /// Write a file whole; empty on success, or why not.
  std::function<std::string(const std::string&, const std::string&)>
      write_file;
  /// Remove a file; empty on success (and when it was not there).
  std::function<std::string(const std::string&)> remove_file;
  /// Called after `fd` itself changed the source files, so the file
  /// watcher does not take its own write for an operator's edit.
  std::function<void()> source_changed;
  /// Whether the file watcher is running: a client that wrote the
  /// files itself may have had its edit loaded before it asked.
  std::function<bool()> autoreload;
  /// The box's change rules, read now. Unset: the defaults, which
  /// refuse nothing a box without the rules accepted.
  std::function<sysconfig::ChangeRulesDoc()> rules;
};
/// The reply for an apply the change rules refuse: `{error, rule,
/// hint, stage: "rules"}`. Nothing when they let it through.
auto RulesRefusal(const ConfirmDeps& deps, const sysconfig::ChangeFacts& facts)
    -> std::optional<nlohmann::json>;

/// The three file operations `fd` really uses for `ConfirmDeps`.
///
/// A write is whole or not at all (a temporary beside the file, then
/// a rename) and keeps the owner and mode of the file it replaces; a
/// new file is 0644 in a directory made 0755. Each returns empty on
/// success, or why not.
auto ReadSourceFile(const std::string& path) -> std::optional<std::string>;
auto WriteSourceFile(const std::string& path, const std::string& text)
    -> std::string;
/// `RemoveSourceFile` takes the directories the file was in with it
/// when they are left empty, up to `stop_at` (not itself): a revert of
/// a split leaves no empty `policy/` behind. With no `stop_at`, the
/// directory the file was in and the one above it, at most.
auto RemoveSourceFile(const std::string& path, std::string_view stop_at = "")
    -> std::string;

/// Apply, confirmed: write what the request carries, reload, and open
/// (or keep open) the window. The reply is what goes to the client;
/// it has `error` when nothing was applied, and then nothing was
/// changed, the files included.
auto ApplyConfirmed(PolicyConfirm* state, ConfirmOutcome* last,
                    const ConfirmDeps& deps, const ConfirmRequest& req)
    -> nlohmann::json;

/// Keep the pending policy.
auto ConfirmPolicy(PolicyConfirm* state, ConfirmOutcome* last,
                   const ConfirmDeps& deps, const std::string& who)
    -> nlohmann::json;

/// Put the previous policy back now: the bundle, then the files. On a
/// bundle that will not load the window stays open, so the deadline
/// tries once more.
auto RevertNow(PolicyConfirm* state, ConfirmOutcome* last,
               const ConfirmDeps& deps, const std::string& who)
    -> nlohmann::json;

/// Start the window again with `minutes` from now.
auto ExtendConfirm(PolicyConfirm* state, const ConfirmDeps& deps,
                   int minutes, const std::string& who) -> nlohmann::json;

/// What the main loop calls: reverts when the deadline has passed.
/// @returns a line for the log when something happened, with whether
///   it is an error, or nothing.
auto ConfirmTick(PolicyConfirm* state, ConfirmOutcome* last,
                 const ConfirmDeps& deps)
    -> std::optional<std::pair<bool, std::string>>;

/// Add the window to a status reply: `policy_unconfirmed` always, and
/// when one is open `policy_pending`, `policy_revert_to`,
/// `policy_revert_in_s`, `policy_window_s`, `policy_applied_s`,
/// `policy_pending_by`, `policy_pending_from`, `policy_pending_summary`,
/// `policy_pending_id`, `policy_pending_comment`,
/// `policy_pending_override` and `policy_restores_source`. `policy_last_change`
/// is how the last window ended, when one has.
auto ConfirmStatus(const PolicyConfirm& state, const ConfirmOutcome& last,
                   std::int64_t now_s, nlohmann::json* status) -> void;

}  // namespace f

#endif  // INCLUDE_F_POLICY_CONFIRM_H_
