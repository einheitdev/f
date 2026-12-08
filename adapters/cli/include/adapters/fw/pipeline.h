/// @file pipeline.h
/// @brief The CLI's half of the change pipeline, as functions of
/// their arguments: what `commit confirmed` was asked for, how a
/// pending change is named, and what a refusal says.
///
/// One pending change per box, whoever made it. `fd` holds the policy
/// window and `f-confd` the system one, and both say whose it is; the
/// CLI and the console read the same answer, so a change applied in
/// one is named, confirmed, reverted and extended from the other.
///
/// Everything here is text in, text out, so the wording an operator
/// reads at the worst moment is held by unit tests and not only by
/// someone having looked at it once.

#ifndef INCLUDE_ADAPTERS_FW_PIPELINE_H_
#define INCLUDE_ADAPTERS_FW_PIPELINE_H_

#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/sysconfig/change_rules.h"

namespace einheit::adapters::fw {

/// The word that lets a commit through with failing tests. A whole
/// word, typed out, so nobody passes it by habit: the compiler's
/// verdict has no such word.
inline constexpr std::string_view kIgnoreTestsFlag = "ignore-failing-tests";

/// The word before what a commit is for, and the word before why it
/// goes ahead although its tests fail. Each takes the words after it,
/// up to the other or the end of the line.
inline constexpr std::string_view kCommentWord = "comment";
inline constexpr std::string_view kReasonWord = "reason";

/// What `commit [confirmed [minutes]] [ignore-failing-tests] [comment
/// <text>] [reason <text>]` asked.
struct CommitArgs {
  /// The confirm window; the box's default when none was named.
  int minutes = 0;
  bool ignore_tests = false;
  /// What the change is for.
  std::string comment;
  /// Why failing tests are overridden.
  std::string reason;
};

/// Read the arguments of `commit` (`confirmed` false: no minutes are
/// accepted) or `commit confirmed`.
/// @param default_minutes The window when none is named: the box's
///   `confirm-default` change rule.
auto ParseCommitArgs(const std::vector<std::string>& args, bool confirmed,
                     int default_minutes =
                         ::f::sysconfig::ChangeRules{}.confirm_default)
    -> std::expected<CommitArgs, std::string>;

/// The words after `comment` in a command's arguments, joined, and the
/// arguments without them: `apply system confirmed 5 comment new
/// uplink` is `{"5"}` and "new uplink".
auto SplitComment(const std::vector<std::string>& args)
    -> std::pair<std::vector<std::string>, std::string>;

/// Minutes from one optional argument, the shared default when there
/// is none (`extend`, and the window of a one-edit apply).
auto ParseWindowMinutes(const std::vector<std::string>& args,
                        std::size_t at,
                        int default_minutes =
                         ::f::sysconfig::ChangeRules{}.confirm_default)
    -> std::expected<int, std::string>;

/// `4 min 10 s`, `45 s`, `2 h 5 min`.
auto FormatLeft(std::int64_t seconds) -> std::string;

/// The pending policy change out of fd's status, or null: `{kind:
/// "policy", by, from, summary, id, left_s, window_s, version,
/// revert_to, restores_source}`.
auto PendingPolicy(const nlohmann::json& status) -> nlohmann::json;

/// The pending system change out of f-confd's confirm state (`{pending,
/// seconds_remaining, commit}`) and its revisions (`[{id, by, at}]`),
/// or null: `{kind: "system", by, id, left_s, commit}`.
auto PendingSystem(const nlohmann::json& confirm_state,
                   const nlohmann::json& commits) -> nlohmann::json;

/// One sentence naming a pending change: what, whose, from where, how
/// long is left.
auto DescribePending(const nlohmann::json& pending) -> std::string;

/// The refusal for a change asked while another is pending: what is
/// waiting, and the two commands that end it.
auto BusyText(const nlohmann::json& pending) -> std::string;

/// The hint under that refusal. Somebody refused a second change is
/// most often somebody making several in a row from a shell, the way
/// the howtos used to show it, so the hint is the way to make several:
/// one session, one window.
auto BusyHint() -> std::string;

/// The last line under a single edit applied outside a session: that
/// the next one waits for this one, and how several share a window.
auto SessionTip() -> std::string;

/// What follows a confirmed apply: the window, and the commands that
/// keep it, undo it and lengthen it. `one_shot` words them for a shell
/// prompt (`einheit-f confirm`).
auto NextSteps(const nlohmann::json& pending, bool one_shot)
    -> std::vector<std::string>;

/// The payload of fd's confirmed apply (`Cmd::kReloadProgConfirmed`).
/// @param files Source files for fd to write: path to text.
/// @param before What the files held before the caller changed them
///   itself: path to text, or nothing for a file that did not exist.
auto ApplyRequest(
    int minutes, const std::string& who, const std::string& summary,
    const std::string& id, const std::map<std::string, std::string>& files,
    const std::map<std::string, std::optional<std::string>>& before)
    -> nlohmann::json;

/// What goes with an apply for fd to hold against the change rules:
/// `{"comment": "", "evidence": {...}}`, merged into `request`.
auto AddEvidence(nlohmann::json request,
                 const ::f::sysconfig::ChangeFacts& facts)
    -> nlohmann::json;

/// One table row per rule for `show change-rules`, out of fd's answer
/// or `ChangeRulesJson`: `[{rule, value, default, values, what}]`.
auto ChangeRuleRows(const nlohmann::json& doc) -> nlohmann::json;

/// A name for a change: when, and a digest of who and what.
auto ChangeId(std::int64_t now_s, const std::string& who,
              const std::string& text) -> std::string;

/// Whether fd's status says it can do what the pipeline asks
/// (`control_protocol` 2), or the refusal naming the upgrade.
auto FdTooOld(const nlohmann::json& status) -> std::string;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_PIPELINE_H_
