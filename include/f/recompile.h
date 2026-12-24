/// @file recompile.h
/// @brief The policy compiled again by the installed fwl, once fwd has
/// started on a bundle an older (or newer) fwl wrote.
///
/// A bundle is BPF objects that fwl emitted. A release that fixes the
/// emitted datapath fixes nothing on a box until the policy is compiled
/// again, and an upgrade compiled nothing: apt, the updater and a plain
/// `systemctl restart fd` all start the new fwd on the bundle `current`
/// names, which the old fwl wrote. 0.18.1's fix of a reused tuple's
/// leak was in force only after `einheit-f reload firewall`, a step an
/// upgrade guide has to say and an operator can miss.
///
/// So fwd, once it is up and filtering on that bundle, asks the
/// installed fwl its version (`fwl --version`), compares it with the
/// one the bundle records (the manifest's `fwl_version`; a bundle from
/// before 0.18.2 records none) and, where they differ, compiles the same
/// source again and hot-swaps it in (RecompileRunning, f/reload.h).
///
/// What it never does:
///
///  - change the policy. The new bundle is installed only when the text
///    it was compiled from is the running bundle's, by fwl's digest; a
///    source edited and not reloaded is said, not loaded.
///  - leave the box without a firewall. A compile or load that fails
///    keeps the running bundle attached and `current` naming it, and is
///    said in the journal, in `fctl status` (`recompile`), in
///    `einheit-f check` and on the console.
///  - touch a bundle it did not compile from its own source: a
///    Kubernetes node's bundles are the agent's, whose recorded source
///    is not fd.yaml's `watch.source`.
///  - run inside a policy confirm window, nor while an update waits to
///    be confirmed by an updater that would take the new bundle for a
///    broken update (f-update before 0.18.2 checks that `current` is the
///    bundle it was before). It waits, and looks again every few
///    seconds; an updater that sets `pending.recompile` in its state
///    accepts the recompile, and it goes ahead.
///
/// The decision is a pure function of what fwd sees (DecideRecompile),
/// and the steps are handed in (RecompileDeps), so it runs in a unit
/// test with no bundle, no fwl and no root.

#ifndef INCLUDE_F_RECOMPILE_H_
#define INCLUDE_F_RECOMPILE_H_

#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace f {

/// Where f-update keeps its state; `pending` is an update not yet
/// confirmed.
inline constexpr std::string_view kUpdateStatePath =
    "/var/lib/f/update/state.json";

/// How often a deferred recompile looks again, in seconds.
inline constexpr std::int64_t kRecompileRecheckS = 10;

/// What f-update's state says about a recompile now.
enum class UpdateHold : std::uint8_t {
  /// No update waits to be confirmed.
  kNone,
  /// One waits, and its updater accepts a recompile (`pending.recompile`).
  kAccepts,
  /// One waits, and its updater checks that `current` is unchanged.
  kHolds,
};

/// f-update's state.json, read: a missing or unreadable file is no
/// update, as for `fwl upgrade-policy`.
auto UpdateHoldFrom(std::string_view state_json) -> UpdateHold;

/// What fwd knows when it decides.
struct RecompileFacts {
  /// fd.yaml's `watch.source` is set and exists.
  bool source_configured = false;
  /// The running bundle records a policy source and it is that path.
  bool bundle_from_source = false;
  /// The running bundle is a fallback the bundle guard chose.
  bool degraded = false;
  /// The running bundle's `fwl_version`; empty before 0.18.2.
  std::string bundle_compiler;
  /// `fwl --version`, or the reason it could not be asked.
  std::expected<std::string, std::string> installed;
  /// A policy change waits to be confirmed.
  bool confirm_armed = false;
  UpdateHold update = UpdateHold::kNone;
};

enum class RecompileAction : std::uint8_t {
  /// Nothing to do, now or later.
  kNone,
  /// Look again in kRecompileRecheckS.
  kDefer,
  /// Compile and load.
  kRecompile,
};

/// What DecideRecompile said, and the state it leaves for `fctl
/// status` when the action is not a recompile.
struct RecompileDecision {
  RecompileAction action = RecompileAction::kNone;
  /// `not_applicable`, `current`, `deferred`, `failed` or `skipped`;
  /// empty for kRecompile.
  std::string state;
  std::string message;
};

/// The decision, from the facts alone.
auto DecideRecompile(const RecompileFacts& facts) -> RecompileDecision;

/// What `fctl status` reports as `recompile`.
struct RecompileStatus {
  /// `pending` (not looked at yet), `not_applicable`, `current`,
  /// `deferred`, `skipped`, `recompiled`, `source_changed` or `failed`.
  std::string state = "pending";
  /// The bundle that ran before, and the one compiled in its place.
  std::string from;
  std::string to;
  /// The compiler the running bundle (`from`) records, and the one
  /// installed.
  std::string compiled_by;
  std::string installed;
  std::string message;
  /// When the state was last set, unix seconds.
  std::int64_t at_s = 0;
  /// When to look next; -1 never.
  std::int64_t due_s = 0;
};

/// Whether `state` is one an operator has to act on or know about:
/// a recompile that failed, a source changed since, or one waiting.
auto RecompileNeedsAttention(std::string_view state) -> bool;

/// The status as JSON.
auto RecompileStatusJson(const RecompileStatus& status) -> nlohmann::json;

/// A recompile that worked: the bundle now running.
struct RecompileDone {
  std::string version;
};

/// Why a recompile did not go live.
struct RecompileRefused {
  /// The running source is not the running bundle's text.
  bool source_changed = false;
  std::string message;
};

/// fwd's hands, for RecompileTick.
struct RecompileDeps {
  /// The facts, gathered now.
  std::function<RecompileFacts()> facts;
  /// The bundle running now (`from`).
  std::function<std::string()> running;
  /// Compile and load (RecompileRunning).
  std::function<std::expected<RecompileDone, RecompileRefused>()> recompile;
  std::function<std::int64_t()> now_s;
};

/// When `status->due_s` has come, decide and act, and log what was done.
/// Returns true when it did something (looked), for tests.
auto RecompileTick(RecompileStatus* status, const RecompileDeps& deps)
    -> bool;

}  // namespace f

#endif  // INCLUDE_F_RECOMPILE_H_
