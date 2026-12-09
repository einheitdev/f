/// @file policy_builder.h
/// @brief The rule builder: rows a person clicks together, and the FWL
/// they are.
///
/// The policy is one `.fw` file and stays one. The builder is a second
/// view of it: every statement of an `@xdp` block is a row, a row the
/// builder understands has a form, and saving the form writes FWL back
/// into the document. Nothing here knows what a rule means; the
/// compiler stays the authority, and every edit returns text for the
/// caller to hand to `fwl check`.
///
/// **What `einheit-f set rule` writes is what this writes.** The
/// statement and its place come from `f::policy` (`f/policy/edit.h`),
/// the module the CLI uses, whenever the rule is one the CLI can
/// express. The builder's additions (several ports, a table as the
/// source, a rate limit, `count`, a comment, a chosen position) are
/// written in the same form and order.
///
/// **A rule the builder cannot express is never touched.** `ParseRule`
/// either reads a statement completely or refuses it; a refused
/// statement is shown as FWL, read-only, and can only be moved or
/// removed whole. Rendering what `ParseRule` read gives back the
/// statement it read, character for character, and that is a test.

#ifndef INCLUDE_ADAPTERS_FW_POLICY_BUILDER_H_
#define INCLUDE_ADAPTERS_FW_POLICY_BUILDER_H_

#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace einheit::adapters::fw {

/// A rule as the builder's form holds it.
struct BuilderRule {
  /// `allow`, `drop` or `count`.
  std::string action;
  /// The counter's name, for `count`.
  std::string counter;
  /// `tcp`, `udp`, `icmp`, or empty for any.
  std::string proto;
  /// Source address or CIDR; empty for any. Not with `src_table`.
  std::string src;
  /// A table the source must be in; empty for none.
  std::string src_table;
  /// Destination address or CIDR; empty for any. Not with `dst_table`.
  std::string dst;
  /// A table the destination must be in; empty for none.
  std::string dst_table;
  /// Destination ports; empty for any. Needs tcp or udp.
  std::vector<int> ports;
  /// `limited by rate_limit(<limit>, per=src_ip)`; 0 for none.
  int limit = 0;

  auto operator==(const BuilderRule&) const -> bool = default;
};

/// Why `rule` cannot be written, or empty.
auto RuleRefusal(const BuilderRule& rule) -> std::string;

/// The FWL statement of `rule`, on one line.
auto RenderRule(const BuilderRule& rule)
    -> std::expected<std::string, std::string>;

/// Read a statement (whitespace collapsed, as `f::policy::Statement`
/// holds it) back into a form. nullopt for anything the form cannot
/// hold exactly: `RenderRule` of the result is `statement`.
auto ParseRule(std::string_view statement) -> std::optional<BuilderRule>;

/// Read a statement as `ParseRule` does, but take what the form holds
/// written another way (its terms in another order, `[22,80]`, `[22]`),
/// and say why when the form cannot hold it at all, naming the part it
/// has no field for. `RenderRule` of the result may differ from
/// `statement`: only `ParseRule` promises it does not.
auto ReadRule(std::string_view statement)
    -> std::expected<BuilderRule, std::string>;

/// What the rule form makes of FWL typed for one statement.
struct FormRead {
  BuilderRule rule;
  /// The comment directly above the statement, as one line.
  std::string comment;
  /// The statement as the form writes it.
  std::string fwl;
  /// `fwl` is the statement as it was written.
  bool exact = false;
};

/// Read `text`, FWL as the sheet's editor holds it (comments and
/// continuation lines as written), into the form: one statement
/// `ReadRule` takes, and at most the comment directly above it.
/// Anything else is refused with what the form would lose.
auto ReadForForm(std::string_view text)
    -> std::expected<FormRead, std::string>;

/// `rule` as the form's fields: `{action, counter, proto, src_kind,
/// src, dst_kind, dst, ports, limit}`, the names `RuleFromForm` reads.
auto FormFields(const BuilderRule& rule) -> nlohmann::json;

/// A `BuilderRule` from a submitted form (`action`, `counter`,
/// `proto`, `src_kind`, `src`, `dst`, `ports`, `limit`).
auto RuleFromForm(const nlohmann::json& form)
    -> std::expected<BuilderRule, std::string>;

/// An edited document and what to say about the edit.
struct BuilderEdit {
  std::string document;
  /// One line for the change log: "add to wan: allow if ...".
  std::string summary;
};

/// Add `rule` to `zone`'s block.
/// @param position 1-based position the rule should take, or 0 for
///   where `set rule` would put it: after the last guarded statement.
/// @param comment A line of prose to put above it; empty for none.
auto AddRule(std::string_view document, const std::string& zone,
             const BuilderRule& rule, int position,
             std::string_view comment)
    -> std::expected<BuilderEdit, std::string>;

/// Replace statement `index` of `zone` with `rule`, and the comment
/// directly above it with `comment`.
auto ReplaceRule(std::string_view document, const std::string& zone,
                 int index, const BuilderRule& rule,
                 std::string_view comment)
    -> std::expected<BuilderEdit, std::string>;

/// Remove statement `index` of `zone`, with the comment directly
/// above it.
auto RemoveRule(std::string_view document, const std::string& zone,
                int index) -> std::expected<BuilderEdit, std::string>;

/// Move statement `index` of `zone` one place up (`delta` -1) or down
/// (+1), with the comment directly above it. The block's `default`
/// stays last: nothing moves past it and it does not move.
auto MoveRule(std::string_view document, const std::string& zone,
              int index, int delta)
    -> std::expected<BuilderEdit, std::string>;

/// Move statement `index` of `zone` to position `to` (both 1-based, `to`
/// as the statement is numbered afterwards), with the comment directly
/// above it. Everything else keeps its place and its text: the result
/// is what `to - index` single moves give. `summary` is empty and the
/// document unchanged when `to == index`: a drop where it was picked up
/// is no edit.
auto MoveRuleTo(std::string_view document, const std::string& zone,
                int index, int to)
    -> std::expected<BuilderEdit, std::string>;

/// An edit made of FWL a person pasted or typed, and where that text
/// stands in the new document, so the compiler's line and column can
/// be put back on what was pasted.
struct RawEdit {
  std::string document;
  /// One line for the change log: "paste into wan at 3: drop if ...".
  std::string summary;
  /// 1-based line of the document holding the text's first line.
  int first_line = 0;
  /// Lines of the text as it was inserted.
  int lines = 0;
  /// Columns taken off the front of every line: the indentation a
  /// pasted block had in common.
  int dedent = 0;
  /// Empty lines dropped from the front of the text.
  int skipped = 0;
};

/// Why `text` cannot go into a zone's block as statements, or empty: it
/// is empty, or a line of it opens a block (`@xdp(...)`) or declares
/// something (`zone`, `endpoints`, `table`, `def`) that lives outside
/// one. Whether the statements are FWL is the compiler's to say.
auto RawRefusal(std::string_view text) -> std::string;

/// Put `text`, one or more FWL statements as written (comments,
/// continuation lines and empty lines kept; a common indentation and
/// empty lines at either end taken off), into `zone`'s block.
/// @param position 1-based position the first statement should take,
///   or 0 for where `set rule` would put a rule.
auto InsertStatements(std::string_view document, const std::string& zone,
                      int position, std::string_view text)
    -> std::expected<RawEdit, std::string>;

/// Replace statement `index` of `zone`, with the comment directly above
/// it, by `text` as `InsertStatements` takes it.
auto ReplaceStatement(std::string_view document, const std::string& zone,
                      int index, std::string_view text)
    -> std::expected<RawEdit, std::string>;

/// Statement `index` of `zone` as written: the comment directly above
/// it and its lines, continuation lines included, with no newline at
/// the end. What the raw editor of a row opens with.
auto StatementSource(std::string_view document, const std::string& zone,
                     int index) -> std::expected<std::string, std::string>;

/// The compiler's diagnostics on a document `edit` made, put back on
/// the text that was given: each gets `where`, `paste` with `line` and
/// `col` counted in that text, or `elsewhere` with the document's own
/// `line` (the text broke something it did not contain). For a check
/// of a policy directory, `file` is the file `edit` is of: only its
/// diagnostics can be on the text.
auto MapPasted(const RawEdit& edit, const nlohmann::json& diagnostics,
               std::string_view file = {}) -> nlohmann::json;

/// What a zone's declaration says about observing it.
struct ZoneObserving {
  /// The zone is declared in this document.
  bool declared = false;
  /// The declaration is one line the builder can rewrite.
  bool editable = false;
  /// `drop_events` is there and not `off`.
  bool drop_events = false;
  /// `stats = on`.
  bool stats = false;
};

/// Read `zone`'s declaration (`zone <name> = [...] { ... }`).
auto ReadZoneObserving(std::string_view document, const std::string& zone)
    -> ZoneObserving;

/// Turn on `what` ("drop_events" or "stats") in `zone`'s declaration.
/// `drop_events` takes the rate another zone of the document already
/// names, because the compiler wants one rate for the box, and `on`
/// otherwise. Refused for a declaration spread over several lines:
/// that one is the editor's.
auto ObserveZone(std::string_view document, const std::string& zone,
                 const std::string& what)
    -> std::expected<BuilderEdit, std::string>;

/// Turn `what` off again in `zone`'s declaration: the attribute is
/// taken out, and the braces with it when nothing is left in them.
/// Refused when the zone does not say it, so a typo is not a success.
auto UnobserveZone(std::string_view document, const std::string& zone,
                   const std::string& what)
    -> std::expected<BuilderEdit, std::string>;

/// The document as the Rules page shows it: per `@xdp` zone its
/// statements in order, each with its FWL, whether the form can hold
/// it, the form's values when it can, and its comment.
/// @returns `{zones: [{zone, rows: [{index, line, text, source, verb,
///   editable, rule, comment, counter, can_up, can_down, form_why}]}],
///   other_blocks: [...]}`, `source` being `StatementSource`'s text
///   and `form_why` what `ReadForForm` says of it (empty: the form
///   can take it).
auto BuilderView(std::string_view document) -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_POLICY_BUILDER_H_
