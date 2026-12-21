/// @file policy_check.h
/// @brief What every client asks of a policy text before it applies
/// it: the diff against what is live, `fwl check`, `fwl test`.
///
/// The console and `einheit-f` put a change through the same steps
/// (candidate, check, test, apply confirmed, confirm or revert), and
/// the steps that are a judgement about text are here, once, so the
/// two cannot disagree about whether a policy compiles or passes its
/// tests. Nothing here opens a socket or knows who is asking: the
/// compiler is handed in as a function that runs a program.

#ifndef INCLUDE_ADAPTERS_FW_POLICY_CHECK_H_
#define INCLUDE_ADAPTERS_FW_POLICY_CHECK_H_

#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/policy/files.h"

namespace einheit::adapters::fw {

/// The confirm window a client opens when nobody names one, in
/// minutes. One number for the console's Apply and `einheit-f commit
/// confirmed`: long enough to open a second session and look, short
/// enough that a lockout ends before anyone drives to the box.
inline constexpr int kDefaultConfirmMinutes = 5;

/// What a subprocess said.
struct ToolResult {
  int rc = -1;
  std::string out;
};

/// Whether `role` may change anything: an operator or an admin. One
/// rule for both clients; a viewer looks.
auto MayChange(std::string_view role) -> bool;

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

/// The diff of `a` against `b` as the review shows it: `{rows: [{kind,
/// a, b, text, moved}], added, removed, moved, same}`.
auto DiffSummary(std::string_view a, std::string_view b) -> nlohmann::json;

/// A diff as text, one line per row: ` ` kept, `+` added, `-` removed,
/// `~` for either half of a line that only moved, and `...` for a gap.
auto DiffText(const nlohmann::json& diff) -> std::string;

/// `fwl check`'s output as diagnostics: `{line, col, severity, message,
/// suggestions: [...]}` per `error: L:C: ...` line, with `file` for a
/// policy directory's (`error: zones/wan.fw:L:C: ...`). Lines that are
/// not one are kept as a diagnostic on line 0.
auto ParseDiagnostics(std::string_view output) -> nlohmann::json;

/// The diagnostics of a `fwl check` that exited `rc` having printed
/// `output`: every one when it failed, and its warnings alone when it
/// passed (the `ok` it prints is not one). A policy that compiles with
/// a warning is still one to say it of.
auto CheckDiagnostics(int rc, std::string_view output) -> nlohmann::json;

/// `fwl test`'s output: `{state: pass|fail|none|error, passed, total,
/// cases: [{file, name, pass, oracles: [{name, result, detail}]}],
/// raw}`.
auto ParseTestOutput(int rc, std::string_view output) -> nlohmann::json;

/// Hex SHA-256 of `text`.
auto Sha256Hex(std::string_view text) -> std::string;

/// A policy's tests: file name (`<name>.pkt`) and text, by name.
using PolicyTests = std::vector<std::pair<std::string, std::string>>;

/// The `.pkt` files of `dir`, by name. Empty when there is no such
/// directory.
auto ListPolicyTests(const std::string& dir) -> PolicyTests;

/// How to run the compiler on a copy of a policy.
struct PolicyTools {
  /// Run a program and collect its output (stdout and stderr).
  std::function<ToolResult(const std::vector<std::string>& argv)> run;
  /// The compiler.
  std::string fwl = "/usr/bin/fwl";
  /// A directory this process may write, for the copies.
  std::string scratch_dir;
  /// The policy's own file name: the compiler's messages name the file.
  std::string file_name = "policy.fw";
};

/// `fwl interpret` on a copy of `files` (one file, or a policy
/// directory when `directory`) and the `.pkt` case `case_text`, with
/// `args` after them (`--sni <name>`): its exit status and what it
/// printed. The copies are gone when it returns.
auto InterpretPolicy(const PolicyTools& tools,
                     const ::f::policy::PolicyFiles& files, bool directory,
                     const std::string& case_text,
                     const std::vector<std::string>& args) -> ToolResult;

/// `fwl check` on `text`: `{ok, ran, diagnostics: [...], raw}`. Run on
/// a copy; the live file is never what the compiler reads.
auto CheckPolicyText(const PolicyTools& tools, const std::string& text)
    -> nlohmann::json;

/// `fwl test` with `text` and `tests`: `ParseTestOutput`'s shape, with
/// `state: none` when there are no tests and `error` when the copy
/// could not be written.
auto TestPolicyText(const PolicyTools& tools, const std::string& text,
                    const PolicyTests& tests) -> nlohmann::json;

/// `fwl check` on a policy directory's files, written to a copy of the
/// directory: `CheckPolicyText`'s shape, each diagnostic with its
/// `file`.
auto CheckPolicyFiles(const PolicyTools& tools,
                      const ::f::policy::PolicyFiles& files)
    -> nlohmann::json;

/// `fwl test --source <copy of the directory>`.
auto TestPolicyFiles(const PolicyTools& tools,
                     const ::f::policy::PolicyFiles& files,
                     const PolicyTests& tests) -> nlohmann::json;

/// Why a text with these results may not be applied, or empty: it does
/// not compile, or it fails its tests (a failure, or a test run that
/// broke). `force_tests` is the caller saying the tests' verdict is
/// known and overridden; nothing overrides the compiler.
auto ApplyRefusal(const nlohmann::json& check, const nlohmann::json& test,
                  bool force_tests = false) -> std::string;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_POLICY_CHECK_H_
