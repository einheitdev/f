/// @file observe.h
/// @brief What fd tells a metrics exporter: reload outcomes and the
/// datapath's per-CPU tallies, by name.
///
/// fd serves no HTTP. On a Kubernetes node f-agent is the exporter
/// (`agent/f_agent/metrics.py`, docs/observability.md): it asks fd over
/// the control socket, exactly as `einheit-f` and the dashboard do, and
/// renders the Prometheus text. What lives here is what fd had no
/// record of before: how many loads it made and refused, how long they
/// took, and the Services and socket tallies nothing read.

#ifndef INCLUDE_F_OBSERVE_H_
#define INCLUDE_F_OBSERVE_H_

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace f {

/// Which path a policy load came through.
enum class ReloadKind : uint8_t {
  /// fd compiled its own source (`reload`, autoreload, confirmed).
  kCompile,
  /// A bundle someone else compiled (`fctl load`, opcode 28: f-agent).
  kLoad,
};

/// Every policy load this daemon attempted since it started.
///
/// Counted at the two entry points (ReloadFromSource and
/// LoadCompiledBundle), so a reload that fails anywhere -- the compile,
/// a bad name, the manifest, the kernel -- is a failure here, and one
/// that worked is a success exactly when the new bundle is `current`.
struct ReloadStats {
  uint64_t ok = 0;
  uint64_t failed = 0;
  /// The fwl compiles fd ran itself; a `kLoad` compiles nothing here.
  uint64_t compiles = 0;
  uint64_t compile_failed = 0;
  /// Of the last attempt: the compile (0 for a load) and the load.
  double last_compile_ms = 0;
  double last_load_ms = 0;
  /// Wall-clock seconds of the last success and of the last attempt;
  /// 0 for none.
  int64_t last_ok_s = 0;
  int64_t last_attempt_s = 0;
  /// The last failure's message, kept until the next success.
  std::string last_error;
};

/// One load's outcome. `compile_ms` < 0: the compile itself failed
/// (and no load was attempted); `error` empty: success.
struct ReloadOutcome {
  ReloadKind kind = ReloadKind::kLoad;
  double compile_ms = 0;
  bool compile_failed = false;
  double load_ms = 0;
  std::string error;
};

/// Fold `outcome`, which happened at wall-clock `now_s`, into `stats`.
auto RecordReload(ReloadStats& stats, const ReloadOutcome& outcome,
                  int64_t now_s) -> void;

/// `fctl status`'s `reloads` section.
auto ReloadStatsToJson(const ReloadStats& stats) -> nlohmann::json;

/// `fwl_svc_stats` slot names, in slot order. A bundle through 0.12 has
/// six, or seven with `filtered` where some frontend names origins; a
/// later one always has nine: `filtered` (0 without origins), then
/// `moved` (a flow given another source port because its 4-tuple at the
/// backend was a live flow's) and `clash` (no port was free, and the
/// tuple was taken). A map's size says which.
inline constexpr const char* kSvcStatNames[] = {
    "translated", "selected", "no_backend", "reversed", "hairpin",
    "error",      "filtered", "moved",      "clash"};

/// `fwl_xdp_stats` slot names, in slot order (XDP NodePort
/// acceleration, `fwl/fwl/accel.py` `STAT_NAMES`): sent on by the XDP
/// object (a frontend's flow, a reply), left to the tc objects, dropped
/// there, and taken but then not sent (`fallback`).
inline constexpr const char* kXdpStatNames[] = {
    "forwarded", "replied", "passed", "dropped", "fallback"};

/// `fwl_sock_stats` slot names, in slot order.
inline constexpr const char* kSockStatNames[] = {
    "connect", "sendmsg", "selected", "no_backend", "reversed",
    "other_netns"};

/// Name each of `values` by `names`, slot for slot: a slot past the
/// names is dropped (a newer compiler's slot this fd cannot name), a
/// name past the values is left out (an older bundle's smaller map).
auto NameSlots(std::span<const char* const> names,
               std::span<const uint64_t> values) -> nlohmann::json;

/// Every slot of the per-CPU array behind `fd`, summed across CPUs,
/// in slot order. Empty when `fd` < 0 or the map cannot be read.
auto ReadPerCpuSlots(int fd) -> std::vector<uint64_t>;

/// What the process itself costs, as Prometheus' process collector
/// reports it: f-agent exports it as `f_fd_process_*`.
struct ProcessFacts {
  double cpu_seconds = 0;
  uint64_t resident_bytes = 0;
  uint64_t virtual_bytes = 0;
  /// Unix time the process started; 0 when it is not known.
  double start_time_s = 0;
  int64_t open_fds = -1;
};

/// The facts of /proc/<pid>/stat's text `stat`, with `ticks` clock
/// ticks a second, pages of `page` bytes, and the boot time `btime_s`
/// (/proc/stat). Zeros where the text is not a stat line.
auto ParseProcStat(std::string_view stat, long ticks, long page,
                   double btime_s) -> ProcessFacts;

/// This process's facts, read now; `status`'s `process` object.
auto SelfProcessJson() -> nlohmann::json;

}  // namespace f

#endif  // INCLUDE_F_OBSERVE_H_
