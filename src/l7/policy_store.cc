/// @file policy_store.cc
/// @brief f-l7's policy, whole or by deltas; see f/l7/policy_store.h.

#include "f/l7/policy_store.h"

#include <atomic>
#include <format>
#include <thread>
#include <utility>

#include "f/l7/handoff.h"

namespace f::l7 {

namespace {

constexpr auto kDrainPoll = std::chrono::microseconds(50);

}  // namespace

auto BudgetError(const MemoryTables& tables, size_t max) -> std::string {
  if (max == 0) {
    return {};
  }
  size_t n = tables.Entries();
  if (n <= max) {
    return {};
  }
  return std::format("its tables hold {} entries, more than f-l7's "
                     "--max-table-entries {}",
                     n, max);
}

void PolicyStore::SetWhole(Policy policy, uint64_t generation) {
  live_ = std::make_shared<Policy>(std::move(policy));
  // The standby is of the policy before: copied again from this one
  // when the first delta comes.
  standby_.reset();
  lag_.clear();
  generation_ = generation;
  publish_(live_);
}

auto PolicyStore::ApplyWhole(const nlohmann::json& doc)
    -> std::expected<void, std::string> {
  if (!live_) {
    return std::unexpected("a table update before any handoff");
  }
  auto next = ApplyTableUpdate(*live_, doc);
  if (!next) {
    return std::unexpected(next.error());
  }
  if (auto over = BudgetError(next->tables, max_entries_); !over.empty()) {
    return std::unexpected(std::move(over));
  }
  SetWhole(std::move(*next), TableGenerationOf(doc));
  return {};
}

auto PolicyStore::Drained(const std::shared_ptr<Policy>& p) const -> bool {
  const auto until = std::chrono::steady_clock::now() + drain_;
  while (true) {
    if (p.use_count() == 1) {
      // The count was read relaxed; the fence makes every worker's
      // reading of the instance, released by its decrement, happen
      // before the writes that follow.
      std::atomic_thread_fence(std::memory_order_acquire);
      return true;
    }
    if (std::chrono::steady_clock::now() >= until) {
      return false;
    }
    std::this_thread::sleep_for(kDrainPoll);
  }
}

auto PolicyStore::ApplyDelta(const nlohmann::json& doc) -> Result {
  Result r;
  if (!live_) {
    r.error = "a table delta before any handoff";
    return r;
  }
  auto delta = ParseTableDelta(live_->ruleset, doc);
  if (!delta) {
    r.error = delta.error();
    return r;
  }
  if (delta->base != generation_) {
    r.outcome = Outcome::kGap;
    r.error = std::format("a table delta from generation {}, f-l7 holds {}",
                          delta->base, generation_);
    return r;
  }
  if (!standby_ || !Drained(standby_)) {
    // A worker still holds the old instance (or there is none): it is
    // let go, never written, and the standby is the live one copied.
    standby_ = std::make_shared<Policy>(*live_);
    lag_.clear();
    ++copies_;
  } else {
    for (const auto& d : lag_) {
      ApplyTableDelta(d, &standby_->tables);
    }
  }
  ApplyTableDelta(*delta, &standby_->tables);
  if (auto over = BudgetError(standby_->tables, max_entries_);
      !over.empty()) {
    // The standby holds what is refused: let go, and copied afresh
    // from the live instance, which nothing changed, at the next delta.
    standby_.reset();
    lag_.clear();
    r.outcome = Outcome::kOverBudget;
    r.error = std::move(over);
    return r;
  }
  publish_(standby_);
  std::swap(live_, standby_);
  lag_.clear();
  generation_ = delta->generation;
  r.entries = delta->Entries();
  lag_.push_back(std::move(*delta));
  r.outcome = Outcome::kApplied;
  return r;
}

}  // namespace f::l7
