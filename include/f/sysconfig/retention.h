/// @file retention.h
/// @brief How much of the disk the box's logs and records may take, and
/// what takes it now.
///
/// Every file f writes that grows is held by something:
///
///  - the journal by journald's own caps, which f-confd writes from
///    `logging.retention` (`PlanJournald`: SystemMaxUse, SystemKeepFree,
///    MaxRetentionSec, Compress);
///  - the console's history by its budget (history_store.h);
///  - the console's change log by rotation at `file_mb` into `keep`
///    gzip generations (adapters/fw/rotating_log.h);
///  - the lease events by their own limit (30 days, 20,000 events),
///    f-update's history by its own (200 entries);
///  - f-confd's configuration snapshots by `PruneSnapshots`;
///  - rsyslog's local files by the box's logrotate (`/etc/logrotate.d/f`
///    and rsyslog's own), and none are written while a collector is
///    configured: the drop-in stops every line after forwarding it.
///
/// `DiskUse` says what each category takes now, for Settings,
/// Monitoring, f-metrics and `show status`.
#ifndef INCLUDE_F_SYSCONFIG_RETENTION_H_
#define INCLUDE_F_SYSCONFIG_RETENTION_H_

#include <cstdint>
#include <expected>
#include <functional>
#include <string>
#include <vector>

#include "f/sysconfig/model.h"

namespace f::sysconfig {

/// `logging.retention` with every default filled in.
struct RetentionLimits {
  int journal_mb = 200;
  int journal_days = 90;
  int file_mb = 4;
  int keep = 5;
  int history_mb = 64;
  int snapshots = 100;
  /// What journald leaves free on the file system, MiB.
  int keep_free_mb = 512;
};

/// One limit's bounds: what a document may say.
struct RetentionBound {
  const char* key;
  int least;
  int most;
};

/// The bounds of each key of `logging.retention`.
auto RetentionBounds() -> const std::vector<RetentionBound>&;

/// The limits `r` says, the defaults where it says nothing.
auto ResolveRetention(const LogRetention& r) -> RetentionLimits;

/// journald's drop-in for `l` (digest-wrapped). Stated: Storage, the
/// caps, MaxRetentionSec, Compress, and the rate limiter off as before.
auto PlanJournald(const RetentionLimits& l) -> std::string;

/// What one category of the box's records takes.
struct DiskCategory {
  std::string name;
  std::string path;
  uint64_t bytes = 0;
  /// Its limit, 0 when none is f's to set.
  uint64_t limit = 0;
};

/// Bytes under `path` (a file or a directory, recursively); 0 when it is
/// not there.
auto PathBytes(const std::string& path) -> uint64_t;

/// The categories f writes on a box, and what each takes now.
/// @param root Prefix for every path (a test's tree; "" on a box).
auto DiskUse(const RetentionLimits& l, const std::string& root = "")
    -> std::vector<DiskCategory>;

/// True when the logs take more than nine tenths of what the limits
/// allow, or the file system they are on has less free than journald
/// is told to leave.
auto DiskTight(const std::vector<DiskCategory>& use, uint64_t fs_free,
               const RetentionLimits& l) -> bool;

/// What pruning the snapshot store did.
struct SnapshotPrune {
  std::vector<std::string> removed;
  uint64_t reclaimed = 0;
};

/// Remove configuration snapshots nothing needs: one is kept when its
/// digest is named by `needed` (the commit history and an open confirm
/// window's rollback target), when it is the baseline, or when it is
/// among the newest `keep`. Only files named as digests are touched.
/// @param dir The snapshot directory.
/// @param needed Says whether a digest is still named.
auto PruneSnapshots(const std::string& dir, int keep,
                    const std::function<bool(const std::string&)>& needed)
    -> SnapshotPrune;

/// Whether `digest` appears in any file under `dir` but `skip` (the
/// commit history names the system configuration it applied by its
/// digest), read once per call.
auto DigestsNamedIn(const std::string& dir, const std::string& skip)
    -> std::function<bool(const std::string&)>;

}  // namespace f::sysconfig

#endif  // INCLUDE_F_SYSCONFIG_RETENTION_H_
