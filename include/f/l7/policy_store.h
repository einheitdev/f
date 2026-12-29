/// @file policy_store.h
/// @brief f-l7's policy as the handoff thread changes it: whole (a
/// handoff, a whole table update) or by table deltas
/// (f/l7/table_delta.h), applied in place.
///
/// The workers read the policy through `Shared::GetPolicy`, a
/// `shared_ptr` copied under a lock and dropped when the decision is
/// made. A delta must never be visible half applied, and must not cost
/// a copy of the tables it leaves alone (the ipcache is the cluster's
/// every pod). So the store keeps two instances, left-right: the live
/// one, which `Shared` hands out, and a standby, which nothing reads.
/// A delta is applied to the standby only, the standby published, and
/// the two swap; the old live instance is brought up to date by the
/// same delta before the next one is applied to it, and only once no
/// worker still holds it (its `use_count` is the store's alone, read
/// with an acquire fence after the workers' releasing decrements). A
/// worker therefore decides by a policy no thread is writing, which is
/// some generation fwd held, whole. When an old instance is still held
/// past `drain`, it is let go and the standby is copied afresh from the
/// live one: slower, never wrong.
///
/// The tables may be bounded (`SetMaxEntries`, f-l7's
/// `--max-table-entries`): every entry of every table together, the
/// ipcache's too. An update past the bound is refused whole, as one
/// that does not read is, and the tables stay as they were: f-l7 holds
/// what it can within its memory, rather than be killed by its
/// container's limit on every handoff of the same tables.

#ifndef INCLUDE_F_L7_POLICY_STORE_H_
#define INCLUDE_F_L7_POLICY_STORE_H_

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/l7/daemon.h"
#include "f/l7/table_delta.h"

namespace f::l7 {

/// Why `tables` are past `max` entries together (f-l7's
/// `--max-table-entries`), or "" when they are not, or `max` is 0.
auto BudgetError(const MemoryTables& tables, size_t max) -> std::string;

class PolicyStore {
 public:
  /// Makes a policy the one in force (`Shared::SetPolicy`).
  using Publish = std::function<void(std::shared_ptr<const Policy>)>;

  explicit PolicyStore(Publish publish,
                       std::chrono::microseconds drain =
                           std::chrono::milliseconds(20))
      : publish_(std::move(publish)), drain_(drain) {}

  /// `policy` in force, at table generation `generation`: after a
  /// handoff, and a whole table update.
  void SetWhole(Policy policy, uint64_t generation);

  /// The most entries the tables may hold together; 0 (the default):
  /// no bound.
  void SetMaxEntries(size_t max) { max_entries_ = max; }
  [[nodiscard]] auto MaxEntries() const -> size_t { return max_entries_; }

  /// A whole table update (f/l7/handoff.h): the tables it names read
  /// again over the policy in force, then in force. Refused, and
  /// nothing changed, when there is no policy, a file does not read,
  /// or the tables would be past the bound (`BudgetError`).
  auto ApplyWhole(const nlohmann::json& doc)
      -> std::expected<void, std::string>;

  enum class Outcome : uint8_t {
    /// In force.
    kApplied,
    /// Its `base` is not the generation held: nothing changed.
    kGap,
    /// It does not read: nothing changed.
    kRefused,
    /// It reads, and the tables would be past the bound: nothing
    /// changed.
    kOverBudget,
  };
  struct Result {
    Outcome outcome = Outcome::kRefused;
    std::string error;
    /// The entries applied.
    size_t entries = 0;
  };
  /// A table delta: read against the policy in force, applied to the
  /// standby and published. Only on the generation held.
  auto ApplyDelta(const nlohmann::json& doc) -> Result;

  /// The table generation in force; 0 before any.
  [[nodiscard]] auto Generation() const -> uint64_t { return generation_; }
  /// The policy in force, or null.
  [[nodiscard]] auto Live() const -> std::shared_ptr<const Policy> {
    return live_;
  }
  /// Times the standby had to be copied whole from the live instance:
  /// the first delta after a whole policy, and an old instance a worker
  /// held past the drain.
  [[nodiscard]] auto StandbyCopies() const -> uint64_t { return copies_; }

 private:
  /// Whether nothing but the store holds `p`, waiting up to `drain_`.
  [[nodiscard]] auto Drained(const std::shared_ptr<Policy>& p) const -> bool;

  Publish publish_;
  std::chrono::microseconds drain_;
  std::shared_ptr<Policy> live_;
  std::shared_ptr<Policy> standby_;
  /// The deltas the live instance has and the standby does not yet.
  std::vector<TableDelta> lag_;
  uint64_t generation_ = 0;
  uint64_t copies_ = 0;
  size_t max_entries_ = 0;
};

}  // namespace f::l7

#endif  // INCLUDE_F_L7_POLICY_STORE_H_
