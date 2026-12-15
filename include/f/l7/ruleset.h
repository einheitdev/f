/// @file ruleset.h
/// @brief `l7.json`, the bundle's ruleset for f-l7, into `Ruleset`, and
/// the tables it names, from their files.
///
/// The format is `docs/reference/l7-ruleset.schema.json`, version
/// `f-l7-ruleset/1` (docs/FWL_V04_SPEC.md § Layer 7, "The ruleset f-l7
/// is given"; `fwl/fwl/l7ruleset.py` writes it). This file is the one
/// place that knows it: the evaluator reads only `Ruleset` (eval.h).
/// The reader refuses what the schema refuses (an unknown key, a value
/// out of its range, a name not canonical), a `schema` it does not know
/// and an `abi` it does not speak, and also what the schema cannot say
/// but the spec does: the default last and unconditional, a verdict
/// that agrees with its action, a table read as the kind it is.

#ifndef INCLUDE_F_L7_RULESET_H_
#define INCLUDE_F_L7_RULESET_H_

#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include "f/l7/eval.h"

namespace f::l7 {

/// The format this reader reads.
inline constexpr std::string_view kRulesetSchema = "f-l7-ruleset/1";
/// How deep a condition may nest.
inline constexpr size_t kExprDepthMax = 32;
/// Entries of a zone's rules at most: 0xFE and 0xFF are reserved.
inline constexpr size_t kRulesMax = 253;

/// Reads `l7.json`. Refuses anything it does not understand, naming
/// where: a ruleset f-l7 half-reads would decide flows the policy did
/// not say how to.
auto LoadRuleset(std::string_view text) -> std::expected<Ruleset, std::string>;

/// Reads a file whole, or nothing if it cannot be read.
using FileReader =
    std::function<std::optional<std::string>(const std::string& path)>;

/// The file at `path` through the filesystem.
auto ReadFile(const std::string& path) -> std::optional<std::string>;

/// One table's entries from its file's text, in `fwd`'s syntax
/// (src/bpf_loader.cc, docs/FWL_V04_SPEC.md § Tables): one entry a
/// line, `#` to the end of a line a comment, the key before a `=` or a
/// space, a value after it (an `fqdn` table's class, required; ignored
/// on the other kinds). Refuses a line that is not an entry of the
/// table's kind, naming it.
auto ParseTable(const TableInfo& info, std::string_view text,
                MemoryTables* tables) -> std::expected<void, std::string>;

/// One line of a table's file (no comment), read as an entry of its
/// table as `ParseTable` reads it; with `key_only` the key alone, and
/// no value (what a table delta removes). Nothing if it is not an entry
/// of the table's kind.
auto ParseEntry(const TableInfo& info, std::string_view item, bool key_only)
    -> std::optional<TableEntry>;

/// Every table of `ruleset` from its `source`. A missing or unreadable
/// file fails, as `fwd`'s load does, except a writable table's: its
/// file is `fwd`'s own, and missing is a table nobody wrote yet.
auto LoadTables(const Ruleset& ruleset, const FileReader& read)
    -> std::expected<MemoryTables, std::string>;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_RULESET_H_
