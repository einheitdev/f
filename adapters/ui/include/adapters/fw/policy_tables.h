/// @file policy_tables.h
/// @brief Tables as the Tables page edits them: declarations in the
/// policy text, and entries as a person pastes them.
///
/// A table has two halves with two different lives, and the page keeps
/// them apart:
///
/// - Its **declaration** (`table <name> { kind = ... max = ... }`) is
///   policy. Declaring, changing or deleting one is an edit of the
///   candidate here, text in and text out, and goes through the
///   pipeline like a rule (policy_change.h).
/// - Its **entries** are data on the running policy. Adding, removing,
///   replacing or forgetting them is a table write `fd` does at once
///   (opcodes 19 to 23 and 31); nothing is recompiled and there is no
///   confirm window. This file only reads what a person pasted and says
///   which lines are entries of the table's kind.
///
/// Nothing here knows what a table means: the compiler stays the
/// authority on a declaration and `fd` on an entry. What is refused
/// here is refused early, with the line it is on.

#ifndef INCLUDE_ADAPTERS_FW_POLICY_TABLES_H_
#define INCLUDE_ADAPTERS_FW_POLICY_TABLES_H_

#include <expected>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/policy_builder.h"

namespace einheit::adapters::fw {

/// A `table` declaration as the form holds it.
struct TableDecl {
  std::string name;
  std::string kind;
  /// Digits, as written.
  std::string max;
  /// Seconds an entry a rule remembered lives; empty for a fed table.
  std::string ttl;
  /// The file a fed table is read from; empty for a learned one.
  std::string source;
  /// `writable = true`: `fd` may change the entries, and the file.
  bool writable = false;
  /// `table <name> = <target>`: another table under a second name.
  std::string alias_of;
  /// Every attribute as written, in order, including those the form
  /// does not hold (`value`, `backends`, ...).
  std::vector<std::pair<std::string, std::string>> attrs;
  /// True when the form holds everything the declaration says.
  bool simple = true;
  /// 1-based first line and line count in the document (with the
  /// comment directly above it not counted).
  int line = 0;
  int lines = 0;
};

/// A statement or declaration that names a table.
struct TableRef {
  /// The block's zone, or empty for a declaration.
  std::string zone;
  /// The block header as written (`@xdp(wan)`), or empty.
  std::string block;
  int line = 0;
  std::string text;
  /// `remember ... in <table>`: the statement writes the table.
  bool writes = false;
};

/// Every table the document declares, in order.
auto ReadTables(std::string_view document) -> std::vector<TableDecl>;

/// Every line outside the table's own declaration that names it.
auto TableReferences(std::string_view document, const std::string& name)
    -> std::vector<TableRef>;

/// Why `decl` cannot be written, or empty. `kinds` is what the compiler
/// accepts (the vocabulary generated from fwl), and an empty list
/// accepts any identifier.
auto TableRefusal(const TableDecl& decl,
                  const std::vector<std::string>& kinds) -> std::string;

/// The declaration as FWL, one attribute per line.
auto RenderTable(const TableDecl& decl) -> std::string;

/// A `TableDecl` from a submitted form (`name`, `kind`, `max`, `ttl`,
/// `source`, `writable`).
auto TableFromForm(const nlohmann::json& form) -> TableDecl;

/// Declare a table: after the last table the document declares, or
/// before its first zone, endpoints or block when it declares none.
/// Declarations precede the first block; the compiler says so.
auto AddTable(std::string_view document, const TableDecl& decl,
              const std::vector<std::string>& kinds)
    -> std::expected<BuilderEdit, std::string>;

/// Rewrite `name`'s declaration in place. Attributes the form does not
/// hold are kept as they were written; the comment above stays.
auto ReplaceTable(std::string_view document, const std::string& name,
                  const TableDecl& decl,
                  const std::vector<std::string>& kinds)
    -> std::expected<BuilderEdit, std::string>;

/// Delete `name`'s declaration and the comment directly above it.
/// Refused while anything names the table, with what does.
auto RemoveTable(std::string_view document, const std::string& name)
    -> std::expected<BuilderEdit, std::string>;

/// One entry of a table of `kind` as `fd` is sent it, or why it is not
/// one. Kinds this does not know (`service`, `fqdn`, ...) pass as
/// written: `fd` judges those.
auto NormaliseEntry(const std::string& kind, std::string_view text)
    -> std::expected<std::string, std::string>;

/// A pasted list, one entry per line; blank lines and `#` comments are
/// skipped. `{accepted: [...], refused: [{line, text, why}]}`; an entry
/// listed twice is refused the second time.
auto ParseEntries(const std::string& kind, std::string_view pasted)
    -> nlohmann::json;

/// What one entry of a table of `kind` looks like, for the field a
/// person types it into: an example, and a sentence.
struct EntryHint {
  /// An entry as it would be typed, e.g. `203.0.113.0/24`.
  std::string example;
  /// What an entry is, in words.
  std::string words;
};

/// The example and the sentence for `kind`.
auto HintForKind(const std::string& kind) -> EntryHint;

/// What decides whether a table's entries can be changed from the page.
struct EntryFacts {
  /// The caller's role may change things.
  bool may_change = false;
  /// The caller may edit the candidate (role, and the policy file can
  /// be written).
  bool may_declare = false;
  /// `fd` answered when asked for its tables.
  bool fd_up = false;
  /// The table is in the running policy.
  bool loaded = false;
  /// The table is declared in the caller's candidate.
  bool declared = false;
  /// The form can rewrite the declaration (no alias, nothing it does
  /// not hold).
  bool simple = false;
  /// Rules write it (it has a ttl).
  bool learned = false;
  /// The running policy lets `fd` change its entries.
  bool run_writable = false;
  /// The candidate declares it `writable = true`.
  bool cand_writable = false;
  /// The candidate differs from the policy that is loaded.
  bool dirty = false;
  /// The file a fed table is read from.
  std::string source;
};

/// What the page offers for a table's entries, and when it offers no
/// write, exactly why and which step makes it possible.
struct EntryAccess {
  bool can_write = false;
  bool can_forget = false;
  bool can_reload = false;
  /// Why entries cannot be written; empty when they can.
  std::string why;
  /// The step that makes it writable: `review` (apply the candidate),
  /// `writable` (declare it writable in the candidate), `new` (declare
  /// a table kept by hand), or empty when there is none to offer.
  std::string step;
};

/// Decide `EntryAccess` from `EntryFacts`.
auto EntriesAccess(const EntryFacts& facts) -> EntryAccess;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_POLICY_TABLES_H_
