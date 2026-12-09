/// @file changes_area.h
/// @brief The Changes area's state machine: one candidate made of the
/// policy's and the system configuration's, applied as one change,
/// watched while it waits for its confirmation, and kept as one entry
/// of the history.
///
/// The two pipelines stay what they were (`PolicyChanges` hands the
/// policy to fd, `SystemChanges` the system configuration to f-confd);
/// this class is what makes them one change to a person:
///
///  - **Pending** is the caller's two candidates as groups
///    (`changes_view.h`), with the checks on their lines, the ticks of
///    `review`, and what an apply would need.
///  - **Apply** applies both parts with one window, the policy first:
///    when f-confd then refuses the system part, the policy part is
///    reverted at once, so a change is applied whole or not at all.
///  - **Live** is the change that waits: a number, who, what it said
///    it is for, what it touched. Confirm and Revert end both parts;
///    a window that runs out ends each by its daemon, and `Settle`
///    notices it. A change made with einheit-f is taken up as the live
///    change too, with what the console can know of it.
///  - **History** is every change that ended, by number, with its
///    groups as they were applied and how it ended.
///
/// Everything outside is handed in; the class writes only under its
/// state directory (`changes/`), so it runs in a unit test.

#ifndef INCLUDE_ADAPTERS_FW_CHANGES_AREA_H_
#define INCLUDE_ADAPTERS_FW_CHANGES_AREA_H_

#include <atomic>
#include <cstdint>
#include <expected>
#include <functional>
#include <mutex>
#include <string>

#include <nlohmann/json.hpp>

#include "adapters/fw/changes_view.h"
#include "adapters/fw/policy_change.h"
#include "adapters/fw/system_change.h"

namespace einheit::adapters::fw {

/// The outside world of the area.
struct AreaDeps {
  PolicyChanges* policy = nullptr;
  SystemChanges* system = nullptr;
  /// Whether the console changes the policy, and the system
  /// configuration, on this box (its features).
  std::function<bool()> policy_on;
  std::function<bool()> system_on;
  /// The system change that is live, or null (settled by the caller).
  std::function<nlohmann::json()> system_pending;
  /// Seconds left on fd's own countdown, or -1 when fd did not say.
  std::function<int64_t()> policy_left;
  /// What the box measures now, for a change's "since apply".
  std::function<nlohmann::json()> baseline;
  std::function<int64_t()> now_s;
  std::function<void(const std::string&)> log;
};

/// The area. Thread-safe.
class ChangesArea {
 public:
  ChangesArea(std::string state_dir, AreaDeps deps);

  /// The caller's candidates as groups, cheaply: the diffs, the ticks,
  /// no compiler run. `{groups, progress}`.
  auto Groups(const Who& who) -> nlohmann::json;

  /// Everything the Pending page shows: `{groups, sections, progress,
  /// strip, unplaced, has_policy, has_system, apply: {can, why_not,
  /// rules, windows, needs, failing}, base, live, counts}`.
  auto Pending(const Who& who) -> nlohmann::json;

  /// Tick group `id` viewed (or not) at `digest`, which must be the
  /// group's as it is now. Returns the progress.
  auto SetViewed(const Who& who, const std::string& id,
                 const std::string& digest, bool on)
      -> std::expected<nlohmann::json, std::string>;

  /// Take group `id` out of the caller's candidate (its file back as
  /// it runs, its part of system.yaml as it runs); empty: all of it.
  auto Discard(const Who& who, const std::string& id)
      -> std::expected<void, std::string>;

  /// Make what runs now the base of the caller's policy candidate.
  auto Rebase(const Who& who) -> std::expected<void, std::string>;

  /// Apply both parts with one window. Returns the live change.
  auto Apply(const Who& who, const ApplyAsk& ask)
      -> std::expected<nlohmann::json, std::string>;

  /// End the live change: keep it, put what ran before back now, or
  /// give it `minutes` more from now (fd's part only: f-confd has no
  /// verb that lengthens a window).
  auto Confirm(const Who& who) -> std::expected<nlohmann::json, std::string>;
  auto Revert(const Who& who) -> std::expected<nlohmann::json, std::string>;
  auto Extend(const Who& who, int minutes)
      -> std::expected<nlohmann::json, std::string>;

  /// The change that is live, or null: `{n, user, via, mine?, comment,
  /// applied_s, window_s, left_s, policy_id, system, groups, touched,
  /// foreign, extend}`. Settled first.
  auto Live() -> nlohmann::json;

  /// Notice a live change whose window ended without the console (it
  /// ran out, or einheit-f ended it), and take up one that einheit-f
  /// opened. Called by every page and the sampler.
  auto Settle() -> void;

  /// The ended changes, newest first, each `{n, user, via, comment,
  /// applied_s, ended_s, outcome, touched, added, removed, policy_id,
  /// system_id}`; the live one first with outcome `watching`.
  auto History(size_t limit) -> nlohmann::json;

  /// One change by number, with its groups, or null.
  auto Entry(int n) -> nlohmann::json;

  /// The newest change that was confirmed, or null: what the box runs.
  auto Base() -> nlohmann::json;

  /// The words of the bar on every page for `live`, seen by `user`:
  /// `#42 by you · Admins only on SSH · Policy · Network`.
  static auto BarLine(const nlohmann::json& live, const std::string& user)
      -> std::string;

 private:
  auto Dir() const -> std::string;
  auto LoadLive() const -> nlohmann::json;
  auto StoreLive(const nlohmann::json& live) const -> void;
  auto NextNumber() -> int;
  auto Finish(nlohmann::json live, const std::string& outcome,
              const std::string& by) -> void;
  auto SettleLocked() -> void;
  auto Input(const Who& who, nlohmann::json* policy_review,
             nlohmann::json* system_review, bool heavy) -> ChangesInput;
  auto Adopt(const nlohmann::json& policy, const nlohmann::json& system)
      -> nlohmann::json;

  std::string state_dir_;
  AreaDeps deps_;
  ViewedLog viewed_;
  std::mutex mu_;
  /// While an apply is under way its first part may already wait: it
  /// is not taken up as a change of its own, nor ended.
  std::atomic<int> applying_{0};
};

/// The services a group of system.yaml is applied to, as the check
/// strip lists them: `{name, unit, check, text}` per service.
auto ServicesOf(const nlohmann::json& groups) -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_CHANGES_AREA_H_
