/// @file table_delta.h
/// @brief A table delta: what fwd sends f-l7 after a runtime write to a
/// table the ruleset reads, in place of the table's whole file
/// (f/l7/handoff.h, "A table update").
///
/// On a node whose ruleset reads the ipcache (a FirewallPolicy's `proxy
/// to` by name, docs/kubernetes-internals.md), every pod that comes or
/// goes is a write to a table of the whole cluster's addresses; sending
/// it whole costs a 50,000-pod cluster about a megabyte and 12 ms a
/// write. A delta carries the keys that changed:
///
///     {"update": "table_delta", "v": 1, "base": 7, "generation": 8,
///      "tables": {"<source>": {"del": ["<key>", ...],
///                              "add": ["<line>", ...]}}}
///
/// `base` is the table generation the delta applies to and `generation`
/// the one it makes. fwd numbers every table state it sends f-l7: the
/// handoff's `table_generation`, a whole table update's `generation`,
/// and each delta's. f-l7 applies a delta only to the generation it
/// holds (`base`); anything else is a gap, and f-l7 asks for the tables
/// whole (f/l7/report.h, "FL7T"). An `add` is a line as the table's
/// file has it (`<key> <value>`, the value where the kind reads one),
/// replacing an entry of the same key; a `del` is a key. Every entry is
/// read before any is applied: a delta is taken whole or refused whole.

#ifndef INCLUDE_F_L7_TABLE_DELTA_H_
#define INCLUDE_F_L7_TABLE_DELTA_H_

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/l7/eval.h"

namespace f::l7 {

inline constexpr std::string_view kUpdateTableDelta = "table_delta";
/// The delta format this f-l7 reads, and fwd writes.
inline constexpr int kTableDeltaVersion = 1;
/// Entries in one delta at most, adds and removals together. fwd sends
/// a table whole long before (a delta past a quarter of its tables).
inline constexpr size_t kTableDeltaEntriesMax = size_t{1} << 20;
/// One entry's text at most: a name of 253 bytes and a class.
inline constexpr size_t kTableDeltaLineMax = 512;

/// One table's part of a delta, read: the removals, then the adds.
struct TableOps {
  uint32_t id = 0;
  std::vector<TableEntry> del;
  std::vector<TableEntry> add;
};

struct TableDelta {
  uint64_t base = 0;
  uint64_t generation = 0;
  std::vector<TableOps> tables;

  /// Adds and removals, over every table.
  [[nodiscard]] auto Entries() const -> size_t;
};

/// Whether `doc` is a table delta.
auto IsTableDelta(const nlohmann::json& doc) -> bool;

/// The table generation a handoff (`table_generation`), a whole table
/// update or a delta (`generation`) brings f-l7 to; 0 where it names
/// none (an fwd before deltas).
auto TableGenerationOf(const nlohmann::json& doc) -> uint64_t;

/// Reads a delta against `ruleset`: every source must be a table the
/// ruleset reads (each table of that source gets the change), every
/// line an entry of its table's kind. Refuses, naming why, a delta of
/// another version, one past its bounds, or one with any entry that
/// does not read; nothing is applied then.
auto ParseTableDelta(const Ruleset& ruleset, const nlohmann::json& doc)
    -> std::expected<TableDelta, std::string>;

/// `delta` into `tables`, in place: each table's removals, then its
/// adds. Cannot fail: every entry was read by `ParseTableDelta`.
void ApplyTableDelta(const TableDelta& delta, MemoryTables* tables);

}  // namespace f::l7

#endif  // INCLUDE_F_L7_TABLE_DELTA_H_
