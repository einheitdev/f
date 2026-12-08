/// @file change_rules.h
/// @brief What a change must have gone through before this box
/// applies it: the box-wide change rules.
///
/// The change pipeline (candidate, check, tests, apply with a confirm
/// window, confirm or revert) has had its habits built in: a commit
/// may skip the window, failing tests may be waved through with a
/// word, nobody has to have looked at the diff. Those are a team's
/// decisions, not the software's, so they are a document an admin
/// sets and every client is held to:
///
///     /etc/f/change-rules.yaml
///
///     review: off
///     tests: override
///     comment: off
///     confirm-default: 5
///     confirm-min: 1
///     confirm-max: 1440
///     confirm-required: off
///
/// With no file every rule has the value above, which is what the box
/// did before the file existed.
///
/// It is not `system.yaml`: a rule about how changes are applied
/// would then be changed by the pipeline it governs, and an unwatched
/// candidate could loosen it. It is not `features.yaml` either, which
/// nobody but root with an editor writes. Like `set autoreload` and
/// `set log level` it is a setting of the daemon, in force at once:
/// `fd` writes the file for an admin (`Cmd::kSetChangeRule`) and reads
/// it again for every apply, so an edit by hand counts too.
///
/// `JudgeChange` is the one judgement. `fd` makes it for every policy
/// apply it is asked for, and the CLI and the console make it before
/// they ask anything of `fd` or `f-confd`, so a refusal reads the same
/// wherever it is met and names the rule and where it is set.
#ifndef INCLUDE_F_SYSCONFIG_CHANGE_RULES_H_
#define INCLUDE_F_SYSCONFIG_CHANGE_RULES_H_

#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace f::sysconfig {

/// Where the rules live unless a daemon is told otherwise.
inline constexpr const char* kChangeRulesPath = "/etc/f/change-rules.yaml";

/// The widest a confirm window may be made, in minutes. Under a minute
/// cannot be confirmed by a person; over a day is a forgotten timer.
/// The same two numbers as `f::kMinConfirmMinutes` and
/// `f::kMaxConfirmMinutes`.
inline constexpr int kWindowFloor = 1;
inline constexpr int kWindowCeiling = 1440;

/// What a failing test means for an apply.
enum class TestRule {
  /// A candidate that fails a test is not applied. No word overrides.
  kMustPass,
  /// It may be applied by someone who says so and says why; the reason
  /// is recorded with the change.
  kOverrideReason,
  /// It may be applied by someone who says so. What every box did
  /// before the rules existed.
  kOverride,
  /// The tests are not run for an apply.
  kOff,
};

/// "must-pass", "override-reason", "override" or "off".
auto TestRuleName(TestRule r) -> std::string;

/// The rules. The defaults are the box's behaviour without a file.
struct ChangeRules {
  /// The diff must have been looked at before the apply.
  bool review = false;
  TestRule tests = TestRule::kOverride;
  /// An apply must say what it is for.
  bool comment = false;
  /// The window a client opens when nobody names one, in minutes.
  int confirm_default = 5;
  /// The shortest and the longest window anybody may ask for.
  int confirm_min = kWindowFloor;
  int confirm_max = kWindowCeiling;
  /// An apply without a confirm window is refused.
  bool confirm_required = false;

  auto operator==(const ChangeRules&) const -> bool = default;
};

/// One rule, for a table: `show change-rules`, the Settings page, the
/// reference.
struct ChangeRuleInfo {
  /// The word in the file, in `set change-rule` and in a refusal.
  const char* key;
  /// What it may be set to: "on | off", "1 to 1440 minutes".
  const char* values;
  /// One sentence on what it does.
  const char* what;
  /// Whether it only means something for the policy (the tests) and
  /// not for the system configuration.
  bool policy_only;
};

/// Every rule, in display order.
auto ChangeRuleTable() -> const std::vector<ChangeRuleInfo>&;

/// The rule `key`'s value in `rules`, as the file writes it. Empty for
/// a key that is not a rule.
auto ChangeRuleValue(const ChangeRules& rules, std::string_view key)
    -> std::string;

/// Set one rule from its word. The error names what the rule may be.
/// The rules as a whole are checked too: a default outside the
/// allowed range, or a minimum above the maximum, is refused and
/// `rules` is left as it was.
auto SetChangeRule(ChangeRules* rules, std::string_view key,
                   std::string_view value)
    -> std::expected<void, std::string>;

/// What is wrong with `rules` as a whole, or empty.
auto CheckChangeRules(const ChangeRules& rules) -> std::string;

/// The rules, read.
struct ChangeRulesDoc {
  ChangeRules rules;
  /// The file they came from. Empty when there is none.
  std::string source;
  /// What is wrong with the file. While this is not empty no apply is
  /// let through: a rule that exists to hold changes back must not
  /// stop holding because of a typing mistake.
  std::vector<std::string> errors;

  auto Ok() const -> bool { return errors.empty(); }
};

/// Read one document's text. `source` is the path, for messages.
auto ParseChangeRules(const std::string& text, const std::string& source)
    -> ChangeRulesDoc;

/// Read `path`. No file is the defaults.
auto LoadChangeRules(const std::string& path) -> ChangeRulesDoc;

/// The file's text for `rules`.
auto RenderChangeRules(const ChangeRules& rules) -> std::string;

/// Write `rules` to `path`, whole or not at all (a temporary beside
/// the file, then a rename), mode 0644. Empty on success, or why not.
auto WriteChangeRules(const std::string& path, const ChangeRules& rules)
    -> std::string;

/// `{ok, source, errors: [...], rules: {review: "off", ...}, table:
/// [{key, value, default, values, what, policy_only}]}`: what `show
/// change-rules` renders, what `fd` answers, and what a template
/// branches on.
auto ChangeRulesJson(const ChangeRulesDoc& doc) -> nlohmann::json;

/// The rules out of `ChangeRulesJson`'s shape, for a client that asked
/// `fd`. A document that does not have the shape is the defaults with
/// an error.
auto ChangeRulesFromJson(const nlohmann::json& j) -> ChangeRulesDoc;

/// What a daemon answers a client that asks for the rules or sets one
/// (`Cmd::kChangeRules`). An empty payload reads: `ChangeRulesJson`.
/// `{"key": "<rule>", "value": "<word>", "who": "<caller>"}` sets the
/// rule, writes `path` and answers with the rules as they now are
/// plus `changed: {key, from, to, who}`; a file that was in error is
/// rewritten from the defaults and the answer says what was thrown
/// away (`discarded`). `{"error": ...}` when the payload is neither,
/// the word is not one the rule takes, or the file cannot be written.
auto ChangeRulesRequest(const std::string& path, std::string_view payload)
    -> nlohmann::json;

/// What is known about an apply when it is asked for.
struct ChangeFacts {
  /// "policy" or "system".
  std::string document = "policy";
  /// Whether it opens a confirm window, and of how many minutes.
  bool confirmed = false;
  int minutes = 0;
  /// The diff was shown to whoever applies, after the last edit.
  bool reviewed = false;
  /// What the tests said: "pass", "fail", "error" (the run broke),
  /// "none" (there are none), "skipped" (not run), or empty when the
  /// client says nothing.
  std::string tests;
  /// The caller asks to apply although the tests do not pass.
  bool override_tests = false;
  /// Why, when it does.
  std::string reason;
  /// What the change is for.
  std::string comment;
};

/// A refusal: which rule, and the sentence for the operator.
struct RuleRefusal {
  /// The rule's key, or "file" when the document itself is in error.
  std::string rule;
  std::string message;
  /// How to go on.
  std::string hint;
};

/// Whether the rules let this apply through. Nothing here looks at who
/// is asking: a rule binds an admin as it binds an operator, and the
/// way around one is to change it, which is on the record.
auto JudgeChange(const ChangeRulesDoc& doc, const ChangeFacts& facts)
    -> std::optional<RuleRefusal>;

/// Whether `minutes` is a window the rules allow, for the one request
/// that moves a deadline without applying anything (`extend`).
auto JudgeWindow(const ChangeRulesDoc& doc, int minutes)
    -> std::optional<RuleRefusal>;

/// Where a rule is set, for the end of a refusal: "an admin sets it
/// with `set change-rule <key> <value>` or in the console under
/// Settings, Change rules (<file>)".
auto WhereSet(const ChangeRulesDoc& doc, std::string_view key)
    -> std::string;

/// The facts as the JSON a client sends `fd` with an apply
/// (`"evidence": {...}`), and back.
auto FactsJson(const ChangeFacts& facts) -> nlohmann::json;
auto FactsFromJson(const nlohmann::json& j, ChangeFacts facts)
    -> ChangeFacts;

}  // namespace f::sysconfig

#endif  // INCLUDE_F_SYSCONFIG_CHANGE_RULES_H_
