/// @file changes_view.h
/// @brief The Changes area: one candidate, whatever it touches, read as
/// a list of groups the way a code review tool reads a pull request.
///
/// The console changes two documents through two pipelines: the policy
/// (fd, `policy_change.h`) and the system configuration (f-confd,
/// `system_change.h`). A person changing the box does not think in
/// documents. They moved the guests onto a VLAN, which is an interface,
/// a zone of the policy, a DHCP server and a test. This file is what
/// turns the two diffs into that list:
///
///  - **Groups.** A policy file, a policy test, or one part of
///    `system.yaml` (its interfaces, its routes, DHCP, DNS, NTP, SSH,
///    logging, the box's name and time zone...), each with its own
///    hunks. `ChangeGroups` decides which group every hunk belongs to;
///    a line of `system.yaml` belongs to the part of the document its
///    keys put it in (`YamlKeyPaths`, `YamlGroupOf`).
///  - **In words.** What a part of `system.yaml` means once changed:
///    "lan: range 10.9.0.100-10.9.0.150 → 10.9.0.0/24". Read from the
///    two documents as the model parses them, so a reordered list or a
///    reformatted line says nothing changed; what the model does not
///    know (a section a later f adds, `change-rules.yaml`) is said key
///    by key (`SummariseYaml`).
///  - **Viewed.** The change rule `review` asks that whoever applies
///    was shown the diff. Here that is a tick per group, kept per user
///    and per content (`ViewedLog`): a group edited after its tick is
///    unread again.
///  - **Checks on their lines.** The compiler, the tests and the
///    validator each say something about a line; `Annotate` puts what
///    they say under that line of that group, and `CheckStrip` sums
///    them up in one row.
///
/// Nothing here opens a socket or reads the box: the pages hand in
/// what the pipelines answered.

#ifndef INCLUDE_ADAPTERS_FW_CHANGES_VIEW_H_
#define INCLUDE_ADAPTERS_FW_CHANGES_VIEW_H_

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

namespace einheit::adapters::fw {

/// Where a group is listed, and as what.
struct GroupKey {
  /// Stable within a change: `sys-dhcp`, `fw-zones-wan`, `pkt-guest`.
  std::string id;
  /// `policy`, `network`, `services` or `settings`.
  std::string section;
  std::string title;
  /// A symbol of the console's sprite.
  std::string icon;
};

/// The key path of every line of a YAML text, in line order (index 0
/// is line 1): the keys of the mappings the line is inside, outermost
/// first, and the line's own key last. A list item's keys count as
/// the list's (`- zone: lan` under `dhcp:` is `services.dhcp.zone`).
/// A blank line or a comment takes the path of the next line that has
/// one, or of the last line before it.
auto YamlKeyPaths(std::string_view text)
    -> std::vector<std::vector<std::string>>;

/// The group a key path of `system.yaml` (or of another file of
/// /etc/f, named by `file`) belongs to.
auto YamlGroupOf(const std::vector<std::string>& path,
                 std::string_view file = "system.yaml") -> GroupKey;

/// What `ChangeGroups` is handed.
struct ChangesInput {
  /// The policy's files, as `PolicyChanges::Diff(user)["files"]`.
  nlohmann::json policy_files = nlohmann::json::array();
  /// The policy's tests, the same shape (`PolicyChanges::TestDiffs`).
  nlohmann::json test_files = nlohmann::json::array();
  /// Where the policy is, for a group's path: `/etc/f/policy` or
  /// `/etc/f/rules.fw`.
  std::string policy_source;
  bool policy_directory = false;
  /// `system.yaml` as it runs and as the candidate has it; both empty
  /// for no system part.
  std::string system_live;
  std::string system_candidate;
  /// Further files of /etc/f by name, before and after (History:
  /// `change-rules.yaml`, `fd.yaml`, `features.yaml`).
  std::vector<std::pair<std::string, std::pair<std::string, std::string>>>
      other_files;
};

/// Every group the change touches, policy first, then the network,
/// the services and the box's settings:
/// `[{id, section, title, icon, path, lang, state, added, removed,
/// rows: [{kind, a, b, text}], digest, summary: [{kind, subject,
/// before, after, text}], notes: {}, flags: []}]`.
///
/// `lang` is `fwl`, `pkt` or `yaml`; `summary` is what the group means
/// in words (`SummaryText` writes one as plain text); `digest` changes
/// whenever what the group shows does.
auto ChangeGroups(const ChangesInput& in) -> nlohmann::json;

/// `system.yaml` (or another YAML file of /etc/f, `file`) as the
/// candidate has it, with group `id`'s hunks taken back to what runs
/// and every other group's left as they are.
auto RevertYamlGroup(std::string_view live, std::string_view candidate,
                     const std::string& id,
                     std::string_view file = "system.yaml") -> std::string;

/// The sections in their order, with the groups of each and their
/// totals: `[{key, label, icon, added, removed, groups: [...]}]`.
auto ChangeSections(const nlohmann::json& groups) -> nlohmann::json;

/// What `system.yaml` (or another file of /etc/f) says differently for
/// group `id`, in words, one item per edit. `kind` is `add`, `del` or
/// `mod`; a `mod` has a `before` and an `after`.
auto SummariseSystem(std::string_view live, std::string_view candidate,
                     std::string_view group_id) -> nlohmann::json;

/// The same for a YAML text the model does not know, key by key.
auto SummariseYaml(std::string_view live, std::string_view candidate,
                   const std::vector<std::string>& under = {})
    -> nlohmann::json;

/// An FWL or .pkt group's edits as statements: what was taken out,
/// what was put in, and a line that became another.
auto SummariseLines(const nlohmann::json& rows) -> nlohmann::json;

/// A group's rows side by side: what runs on the left, the candidate
/// on the right, a removed line beside the line put in its place.
/// `[{kind: ctx | change | gap, l: {kind, no, text} | null, r: ...,
/// notes: [...]}]`; the notes of a row go under its pair.
auto SideBySide(const nlohmann::json& rows) -> nlohmann::json;

/// The sprite's symbol for a state word: good, bad, warn, info, none.
auto StateIcon(std::string_view state) -> std::string;

/// What the page draws of each group beside its rows: `pairs` (side
/// by side, `hl`/`hr` for a side that has a line), `mode` (the view it
/// opens in: FWL side by side, a test in one column, YAML in words)
/// and `mark` (`bad` or `warn` when a flag says so).
auto DecorateGroups(nlohmann::json* groups) -> void;

/// The strip's and its details' `sicon`.
auto DecorateStrip(nlohmann::json* strip) -> void;

/// The group shown first: `asked` when it is one of `groups`, else the
/// first with something to say, else the first; empty for none.
auto PickGroup(const nlohmann::json& groups, const std::string& asked)
    -> std::string;

/// A summary item as one line of plain text: `lan: range a → b`.
auto SummaryText(const nlohmann::json& item) -> std::string;

/// What fd's and f-confd's checkers said, for `Annotate`.
struct CheckInput {
  /// `fwl check`: `{ok, diagnostics: [{file?, line, col, severity,
  /// message}]}`.
  nlohmann::json check = nlohmann::json::object();
  /// `fwl test`: `{state, passed, total, cases: [{file, name, pass,
  /// detail}]}`.
  nlohmann::json test = nlohmann::json::object();
  /// The validator: `{ok, diagnostics: [{code, severity, message, hint,
  /// line}]}` over the candidate `system.yaml`.
  nlohmann::json system = nlohmann::json::object();
  /// For a policy directory: the file and its own line for a line of
  /// the text the tests ran on. Unset: the one file, line for line.
  std::function<std::pair<std::string, int>(int)> locate;
  /// The policy file of a one-file policy (`rules.fw`).
  std::string single_file;
};

/// Put what the checkers said under the lines they are about: a
/// compile error under its line, a failing test under the line that
/// decided it (else on its own .pkt group, else on the first policy
/// group), a validator's warning under its key. Each group gains
/// `notes: {"<candidate line>": [{state, text, source}]}`, `flags:
/// [{state, text}]` and `unplaced` lists what fits no group.
auto Annotate(nlohmann::json* groups, const CheckInput& in)
    -> nlohmann::json;

/// The line a failing test names as the one that decided it (`fwl
/// test`: "... (decided by line 16)", "(the default, line 21)"), or 0.
auto DecidingLine(std::string_view detail) -> int;

/// The checks as one strip: Compile, Tests n/m, System, Services and
/// Base, each `{key, icon, label, state, value, detail: [{state, label,
/// text}]}`. `services` is `[{name, unit, touched}]`; `base` is `{state,
/// value, detail}` as the page decided it. A check the change has no
/// part for says `none`.
auto CheckStrip(const CheckInput& in, bool has_policy, bool has_system,
                const nlohmann::json& services, const nlohmann::json& base)
    -> nlohmann::json;

/// The ticks: which groups each user marked as viewed, and the content
/// each tick was for. Kept in `dir` (one file per user) when it is not
/// empty, so a restart keeps them. Thread-safe.
class ViewedLog {
 public:
  explicit ViewedLog(std::string dir = {});

  /// Tick (or untick) group `id` for `user` at `digest`.
  auto Set(const std::string& user, const std::string& id,
           const std::string& digest, bool on) -> void;

  /// Forget every tick of `user` (their candidate is gone or applied).
  auto Clear(const std::string& user) -> void;

  /// Mark each of `groups` `viewed: true|false` for `user`: true only
  /// when the tick was for the group's content as it is now. Returns
  /// `{viewed, total, all}`.
  auto Apply(const std::string& user, nlohmann::json* groups) const
      -> nlohmann::json;

 private:
  auto Load(const std::string& user) const
      -> std::map<std::string, std::string>;
  auto Store(const std::string& user,
             const std::map<std::string, std::string>& ticks) const -> void;

  std::string dir_;
  mutable std::mutex mu_;
  mutable std::map<std::string, std::map<std::string, std::string>> cache_;
};

/// A group id made from a file or key name: lower case, letters and
/// digits, the rest one `-`.
auto GroupSlug(std::string_view prefix, std::string_view name)
    -> std::string;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_CHANGES_VIEW_H_
