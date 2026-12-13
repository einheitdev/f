/// @file health.h
/// @brief Whether f-l7 can do its work, as a probe reads it.
///
/// f-l7 writes its state into its `--health` file once a second
/// (`HealthJson`): `at_s` (the wall clock), `state` (`waiting` for fwd,
/// `connected` to it with nothing handed over yet, `working` with the
/// rings drained and the heartbeat written, `failed` when a handoff
/// could not be taken or the work stopped), `ready` and `reason`.
/// `f-l7 --probe ready|alive --health <file>` judges that file
/// (`Judge`): the container's readiness and liveness probes, which
/// run outside f-l7's seccomp filter and need no access to fwd.
///
/// Ready: the file is under `kReadyFreshS` old and the state is
/// `connected` or `working`. An f-l7 whose handoff failed (a runtime
/// seccomp profile that refuses bpf(2): the rings cannot be read) is
/// running and not ready, and says why. Alive: the file is under
/// `kAliveFreshS` old, so a hung f-l7 is restarted and a failed one is
/// not restarted into the same failure.

#ifndef INCLUDE_F_L7_HEALTH_H_
#define INCLUDE_F_L7_HEALTH_H_

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace f::l7 {

/// What f-l7 is doing, for a probe.
enum class HealthState { kWaiting, kConnected, kWorking, kFailed };

/// The facts the state is read from.
struct Health {
  /// Connected to fwd's handoff socket.
  bool connected = false;
  /// A handoff is in force: rings, maps and sockets in hand.
  bool taken = false;
  /// Every worker turned within the last second.
  bool workers_live = false;
  /// Writing the heartbeat into `fwl_l7_cfg` failed.
  bool heartbeat_failed = false;
  /// Why the last handoff was not taken; empty when it was.
  std::string failure;
};

/// The newest a stats file must be for `--probe ready`, and for
/// `--probe alive`, in seconds.
inline constexpr int64_t kReadyFreshS = 5;
inline constexpr int64_t kAliveFreshS = 30;

/// The state the facts say.
auto HealthStateOf(const Health& h) -> HealthState;

/// `waiting`, `connected`, `working` or `failed`.
auto HealthStateName(HealthState s) -> std::string_view;

/// Why the state is what it is, in a sentence.
auto HealthReason(const Health& h) -> std::string;

/// `{at_s, state, ready, reason}`, merged into the stats file.
auto HealthJson(const Health& h, int64_t now_s) -> nlohmann::json;

/// What a probe asks.
enum class Probe { kReady, kAlive };

/// `ready` or `alive`; nullopt for anything else.
auto ProbeOf(std::string_view word) -> std::optional<Probe>;

/// A probe's verdict and what it prints.
struct ProbeResult {
  bool pass = false;
  std::string say;
};

/// Judges a stats file's document at `now_s` (the wall clock).
auto Judge(const nlohmann::json& stats, int64_t now_s, Probe probe)
    -> ProbeResult;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_HEALTH_H_
