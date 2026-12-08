/// @file observe_verbs.h
/// @brief What f-confd tells an observer: the `observe` verb (what
/// f-metrics exports of the configuration plane) and the
/// `metrics_password` verb (the metrics endpoint's credentials file).
///
/// f-metrics runs as a user of its own with the control group and no
/// other privilege: it may ask fd and this daemon, and may read
/// nothing of /etc/f or /var/lib/f. What it exports of the system
/// configuration, the confirm window, the change count and the box's
/// update state comes from here, as one JSON object, so that a scrape
/// is one request and nothing a client sends is a path.
#ifndef INCLUDE_F_CONFD_OBSERVE_VERBS_H_
#define INCLUDE_F_CONFD_OBSERVE_VERBS_H_

#include <cstdint>
#include <functional>
#include <optional>
#include <string>

#include <nlohmann/json.hpp>

#include "einheit/cli/confd/runtime.h"
#include "f/sysconfig/model.h"

namespace f::confd {

/// The verbs' names on the wire.
inline constexpr const char* kObserveVerb = "observe";
inline constexpr const char* kMetricsPasswordVerb = "metrics_password";
inline constexpr const char* kLogCaVerb = "log_ca";

/// What the `observe` verb reads, each at every call.
struct ObserveSources {
  /// Commits in the configuration history.
  std::function<std::size_t()> commits;
  /// The open confirm window, if any: (pending commit, rollback to,
  /// deadline in epoch milliseconds).
  std::function<std::optional<nlohmann::json>()> confirm;
  /// The running system configuration, parsed; nullopt when there is
  /// none or it does not parse.
  std::function<std::optional<sysconfig::SystemConfig>()> running;
  /// f-update's status as JSON, or null. Called at most once a minute.
  std::function<nlohmann::json()> update;
  /// The clock, epoch seconds.
  std::function<std::int64_t()> now;
  /// What the logs and records take on disk, and the limits
  /// (f/sysconfig/retention.h). Called at most once a minute.
  std::function<nlohmann::json()> disk;
  /// The box's own backups and the configuration's history, as
  /// `BackupFacts` and `HistoryFacts` make them. Called at most once a
  /// minute.
  std::function<nlohmann::json()> backups;
  std::function<nlohmann::json()> history;
};

/// The answer of `observe`, built from `src`. Pure but for `src`.
///
///     {"commits": 12,
///      "confirm": {"open": false} | {"open": true, "pending": 13,
///                  "rollback_to": 12, "deadline_s": 1765000000},
///      "dhcp": [{"zone": "lan", "pool_size": 200,
///                "ranges": [["192.168.0.10", "192.168.0.209"]]}],
///      "update": {...f-update status...} | null,
///      "dns": true (the box forwards DNS) | false | null,
///      "metrics": {"enabled": true, "port": 9890, "tls": true,
///                  "auth": false, "bind": ""}}
auto ObserveJson(const ObserveSources& src, const nlohmann::json& update)
    -> nlohmann::json;

/// What an observer is told of f-backup's `status`: how many backups,
/// their bytes, the newest one's time and trigger, the schedule, and
/// (from `results`, trigger -> systemd's Result of its last run) whether
/// each trigger's last run succeeded. Null for a status that is not one.
auto BackupFacts(const nlohmann::json& status,
                 const nlohmann::json& results) -> nlohmann::json;

/// What an observer is told of f-history's `status`: commits, whether a
/// remote is set, whether the head is pushed, the last push's time and
/// whether it worked. Null for a status that is not one.
auto HistoryFacts(const nlohmann::json& status) -> nlohmann::json;

/// How many IPv4 addresses `start`..`end` holds; 0 when either is not
/// an IPv4 address or the range runs backwards.
auto Ipv4RangeSize(const std::string& start, const std::string& end)
    -> std::uint64_t;

/// The `observe` verb. f-update's status is asked at most once a
/// minute; the rest at every call.
auto ObserveVerb(ObserveSources src) -> einheit::cli::confd::ProductVerb;

/// What writes the credentials file: (path, text) -> error or "".
using CredentialsWriter =
    std::function<std::string(const std::string&, const std::string&)>;

/// `metrics_password <user> <hash>`: replace the metrics endpoint's
/// one account with `user` and `hash` (a `pbkdf2-sha256$...` string
/// the client made: the password itself never reaches this daemon or
/// its log). `metrics_password` with no argument empties the file.
/// Admin only. The user is a short word; the hash must have the
/// scheme's shape.
/// @param path The file (f/sysconfig/metrics.h kMetricsUsersPath).
/// @param write How it is written (0640 root, group of f-metrics).
/// @param restart What restarts f-metrics to read it again.
auto MetricsPasswordVerb(std::string path, CredentialsWriter write,
                         std::function<void()> restart)
    -> einheit::cli::confd::ProductVerb;

/// `log_ca <host> <pem>`: keep the CA a TLS log collector's certificate
/// must chain to, as `<dir>/<host>.pem`, and answer `path=<file>`, the
/// value `ca:` then names. Refused: a host that is not a name or an
/// address, a text that is not one PEM certificate (checked with
/// OpenSSL), more than 64 KiB.
/// @param dir kLogCaDir on a box.
/// @param write (path, text) -> error or "".
auto LogCaVerb(std::string dir, CredentialsWriter write)
    -> einheit::cli::confd::ProductVerb;

/// Whether `hash` has the shape `pbkdf2-sha256$<n>$<b64>$<b64>`.
auto IsPbkdf2Hash(const std::string& hash) -> bool;

}  // namespace f::confd

#endif  // INCLUDE_F_CONFD_OBSERVE_VERBS_H_
