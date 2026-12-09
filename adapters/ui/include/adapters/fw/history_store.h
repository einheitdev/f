/// @file history_store.h
/// @brief The dashboard's history on disk: what each series closed,
/// kept across a restart of the console.
///
/// One file a series under the state directory's `history/`, of a
/// fixed size: a header, then each tier's ring of 32-bit floats, slot
/// for slot as the series keeps it in memory. A closed bucket is one
/// `pwrite` of four bytes at its slot, and the tier's newest bucket is
/// written to the header beside it; a silence is one write of NaN for
/// its run. Nothing grows: the file is made at its full size once, and
/// a bucket a ring has gone round past is overwritten in place, which
/// is the downsampling and the retention at once. Read back whole at
/// start (`Open`). No library: the format is the ring.
///
///     offset  size  what
///     0       8     "FHIST01\0"
///     8       4     tiers (n)
///     12      4     0
///     16      32*n  per tier: step_s (i32), capacity (u32),
///                   first bucket (i64), newest bucket (i64),
///                   flags (u32, 1 = holds data), 0 (u32)
///     ...     4*c   each tier's ring, float32 little-endian, in turn
///
/// The budget is in bytes: a series whose file would take the store
/// past it is not kept on disk, and is given `ShortTiers` in memory
/// instead (the caller asks `Admits`). Files of series the console no
/// longer records are removed oldest-first when the files on disk are
/// over the budget at start.
#ifndef INCLUDE_ADAPTERS_FW_HISTORY_STORE_H_
#define INCLUDE_ADAPTERS_FW_HISTORY_STORE_H_

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "adapters/fw/history.h"

namespace einheit::adapters::fw {

/// What one file of the store takes on disk, header included.
auto HistoryFileBytes(const std::vector<TierSpec>& tiers) -> uint64_t;

/// A series name as a file name: letters, digits, `-` and `_` as they
/// are, every other byte `%XX`. Reversible, and never a path.
auto HistoryFileName(std::string_view series) -> std::string;

/// The series a file name was made from, or "" when it is not one.
auto HistorySeriesName(std::string_view file) -> std::string;

/// The store.
class HistoryStore {
 public:
  /// @param dir The directory (made if missing).
  /// @param budget_bytes The most the files may take together.
  HistoryStore(std::string dir, uint64_t budget_bytes);
  ~HistoryStore();
  HistoryStore(const HistoryStore&) = delete;
  auto operator=(const HistoryStore&) -> HistoryStore& = delete;

  /// Whether a series of `tiers` may be kept: it already has its file,
  /// or one more fits in the budget.
  auto Admits(std::string_view name, const std::vector<TierSpec>& tiers)
      -> bool;

  /// The series `name` with `tiers`, given back what its file holds
  /// (when the file is of the same tiers) and writing to it from now
  /// on. A file that is not of these tiers, or not a store's file, is
  /// replaced. Only for a series `Admits` took.
  auto Open(const std::string& name, const std::vector<TierSpec>& tiers)
      -> Series;

  /// Bytes the store's files take now.
  auto DiskBytes() const -> uint64_t;

  /// Series kept on disk.
  auto Kept() const -> size_t;

  /// The budget.
  auto Budget() const -> uint64_t { return budget_; }

  /// Why the store could not write, or "".
  auto Error() const -> std::string;

  /// The directory.
  auto Dir() const -> const std::string& { return dir_; }

 private:
  struct File;

  auto Prune() -> void;
  auto Write(File* f, size_t tier, int64_t first,
             const std::vector<float>& values) -> void;

  std::string dir_;
  uint64_t budget_;
  mutable std::mutex mu_;
  std::map<std::string, std::shared_ptr<File>> files_;
  uint64_t bytes_ = 0;
  std::string error_;
};

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_HISTORY_STORE_H_
