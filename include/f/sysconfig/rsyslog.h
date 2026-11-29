/// @file rsyslog.h
/// @brief rsyslog backend: getting the log off the box.
///
/// The strategic position of `SYSTEM_CONFIG_MODEL.md` applied to one
/// more daemon — rsyslog is somebody else's and it is good, so the
/// model generates its config and nobody edits it by hand.
///
/// Why it exists at all: `show log` reads the local journal, and a
/// firewall whose log lives only on the firewall fails the first
/// question an audit asks. It fails it hardest in the case the
/// persistent log level was built for — something killed the
/// appliance and we want to know what — because if the box is gone,
/// so is the evidence.
///
/// **Everything is forwarded, not just `f`'s own lines.** An
/// appliance that shipped only its firewall messages would leave the
/// kernel oops, the OOM kill and the disk error that explain the
/// outage sitting on the box that had it.

#ifndef INCLUDE_F_SYSCONFIG_RSYSLOG_H_
#define INCLUDE_F_SYSCONFIG_RSYSLOG_H_

#include <expected>
#include <string>
#include <vector>

#include "f/sysconfig/dnsmasq.h"
#include "f/sysconfig/model.h"

namespace f::sysconfig {

/// What an rsyslog generation produced, before anything touches disk.
struct RsyslogPlan {
  /// False when no collector is configured. The artifact is then
  /// removed rather than written empty: a file forwarding nowhere
  /// reads, to the next person, as forwarding that is broken.
  bool needed = false;
  /// The complete file contents.
  std::string content;
  /// Collectors, rendered as `host:port/protocol` for reporting.
  std::vector<std::string> targets;
};

/// Render the model as an rsyslog forwarding config. Pure.
auto PlanRsyslog(const SystemConfig& cfg) -> RsyslogPlan;

/// Compare the artifact at `path` against what `cfg` generates.
auto CheckRsyslogDrift(const SystemConfig& cfg,
                       const std::string& path) -> DriftKind;

/// Where the backend writes.
///
/// `/etc/rsyslog.d/` because that is the drop-in directory rsyslog
/// already includes; a file anywhere else needs a second edit to a
/// file we do not own.
struct RsyslogOptions {
  std::string conf_path = "/etc/rsyslog.d/10-f-remote.conf";
  bool refuse_on_drift = true;
};

/// generate -> write. Restarting rsyslog is the caller's business.
auto ApplyRsyslog(const SystemConfig& cfg,
                  const RsyslogOptions& opts)
    -> std::expected<ApplyReport, Error<BackendError>>;

}  // namespace f::sysconfig

#endif  // INCLUDE_F_SYSCONFIG_RSYSLOG_H_
