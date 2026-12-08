/// @file diagnostics.h
/// @brief Network, Diagnostics: ping, traceroute and a DNS lookup run
/// from the box, and its neighbour table.
///
/// A person at a browser names a target and the box runs a program
/// about it. Everything here exists to keep that from being more than
/// it says:
///
/// - **No shell, ever.** A request becomes an argument vector
///   (`DiagnosticPlan`) and the program is started with `posix_spawn`
///   from a fixed directory list. Nothing a browser sent is a command
///   line, and nothing is interpolated into one.
/// - **The target is an address or a host name, by a strict pattern.**
///   An IPv4 or IPv6 address as `inet_pton` reads it, or labels of
///   letters, digits and `-` joined by dots. It can therefore not
///   begin with `-` (it would be read as an option), and it is passed
///   after `--` as well.
/// - **Every number is capped**: how many probes, how long each may
///   wait, how many hops, and the whole run has a deadline after which
///   it is killed. Its output is capped too.
/// - **Rate limited**: one run at a time for the box, and a pause
///   between runs of one user.
/// - **No privilege.** The programs are run as the console's own user
///   (www-data on an appliance, with NoNewPrivileges): `ping` through
///   the kernel's unprivileged ICMP sockets, `traceroute` or
///   `tracepath` with UDP probes, `getent` for the lookup, `ip` to
///   read the neighbour table. There is no helper, no sudo rule and no
///   capability for this page.
///
/// What is decided is a function of its inputs and is tested as one;
/// the runner is tested with programs that only print and sleep.

#ifndef INCLUDE_ADAPTERS_FW_DIAGNOSTICS_H_
#define INCLUDE_ADAPTERS_FW_DIAGNOSTICS_H_

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace einheit::adapters::fw {

/// The most probes a ping sends, and the default.
inline constexpr int kDiagMostCount = 10;
inline constexpr int kDiagCount = 4;
/// The longest one probe may wait for its answer, seconds.
inline constexpr int kDiagMostWaitS = 5;
inline constexpr int kDiagWaitS = 2;
/// The most hops a traceroute follows.
inline constexpr int kDiagMostHops = 20;
/// The most a run may print before it is cut, bytes.
inline constexpr std::size_t kDiagMostOutput = 64 * 1024;

/// True when `s` is an IPv4 or IPv6 address as `inet_pton` reads one.
auto IsDiagAddress(const std::string& s) -> bool;

/// True when `s` is a host name: labels of letters, digits and `-`
/// (not first, not last), joined by single dots, at most 253 long.
auto IsDiagHostName(std::string_view s) -> bool;

/// One run, decided.
struct DiagnosticPlan {
  /// `ping`, `traceroute` or `lookup`.
  std::string tool;
  /// The program and its arguments. `argv[0]` is a bare name, looked
  /// up in the runner's own directory list.
  std::vector<std::string> argv;
  /// The same as a person would type it, for the page and the log.
  std::string words;
  /// After this long the run is killed, seconds.
  int deadline_s = 0;
};

/// Which of the programs a plan may need are on this box: the answer
/// of `access(X_OK)` over the runner's directory list.
using HasProgram = std::function<bool(const std::string& name)>;

/// Decide a run from a form: `{"tool": "ping|traceroute|lookup",
/// "target": "...", "count": "4", "wait": "2"}`.
///
/// Refused in plain words, with no plan, when the tool is not one of
/// the three, the target is neither an address nor a host name, or a
/// number is not one or is out of its range. `traceroute` is the
/// program of that name where the box has it and `tracepath` where it
/// has only that; with neither the refusal says which package holds
/// one. A lookup of an address is a reverse lookup.
auto PlanDiagnostic(const nlohmann::json& form, const HasProgram& has)
    -> std::expected<DiagnosticPlan, std::string>;

/// The directories a diagnostic program is looked for in, in order.
auto DiagProgramDirs() -> const std::vector<std::string>&;

/// The full path of `name` in `DiagProgramDirs()`, or empty. `name` is
/// one of the runner's own words, never a browser's.
auto FindDiagProgram(const std::string& name) -> std::string;

/// How often somebody may start a run.
class DiagLimiter {
 public:
  /// @param pause How long one user waits between two runs.
  explicit DiagLimiter(std::chrono::milliseconds pause)
      : pause_(pause) {}

  /// Empty when `user` may start a run at `now`, which is then counted;
  /// otherwise why not.
  auto Admit(const std::string& user,
             std::chrono::steady_clock::time_point now) -> std::string;

 private:
  std::chrono::milliseconds pause_;
  std::mutex mu_;
  std::map<std::string, std::chrono::steady_clock::time_point> last_;
};

/// Runs one program at a time and keeps what it printed.
class DiagRunner {
 public:
  DiagRunner();
  ~DiagRunner();
  DiagRunner(const DiagRunner&) = delete;
  auto operator=(const DiagRunner&) -> DiagRunner& = delete;

  /// Start `plan` for `user`. The id of the run, or why it was not
  /// started: another run is still going, or the program is not on
  /// this box.
  /// @param program The full path to run as `argv[0]`.
  auto Start(const DiagnosticPlan& plan, const std::string& program,
             const std::string& user)
      -> std::expected<std::string, std::string>;

  /// What run `id` has printed from byte `from` on, for its owner:
  ///
  ///     {"ok": true, "out": "...", "next": 812, "done": false,
  ///      "state": "running|finished|failed|killed|stopped",
  ///      "words": "ping -n -c 4 ...", "note": "..."}
  ///
  /// `{"ok": false, "error": ...}` for a run that is not `user`'s or
  /// is no longer kept.
  auto Read(const std::string& id, const std::string& user,
            std::size_t from) -> nlohmann::json;

  /// End run `id` now, for its owner. True when it was running.
  auto Stop(const std::string& id, const std::string& user) -> bool;

  /// True while a run is going.
  auto Busy() -> bool;

 private:
  struct Job;

  std::mutex mu_;
  std::map<std::string, std::shared_ptr<Job>> jobs_;
  std::vector<std::string> order_;
  std::uint64_t seq_ = 0;
};

/// The neighbour table from `ip -j neigh show`, as rows `{"address",
/// "mac", "dev", "state", "family", "router"}` sorted by port and
/// address. An entry with no link-layer address (FAILED, INCOMPLETE)
/// is kept with `mac` empty: that somebody is asked for and does not
/// answer is what the table is read for.
auto ParseIpNeighbours(std::string_view ip_json) -> nlohmann::json;

/// The same rows from the text of `/proc/net/arp`, IPv4 only: for a
/// box without `ip`.
auto ParseProcArp(std::string_view proc_net_arp) -> nlohmann::json;

/// Network, Diagnostics, the neighbour panel:
///
///     {"neighbours": [{..., "zone": "lan", "state_class": "good"}],
///      "read": true, "source": "ip neigh", "count": 3}
///
/// @param rows The parsed table.
/// @param read False when neither source could be read.
/// @param source What was read: `ip neigh` or `/proc/net/arp`.
/// @param system_live The applied `system.yaml`, for each port's zone.
auto NeighboursView(const nlohmann::json& rows, bool read,
                    const std::string& source,
                    std::string_view system_live) -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_DIAGNOSTICS_H_
