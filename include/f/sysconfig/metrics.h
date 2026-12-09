/// @file metrics.h
/// @brief The settings file f-metrics reads: what `metrics:` in
/// system.yaml says, as `key=value` lines.
///
/// f-metrics (agent/f_agent/appliance.py) does not parse system.yaml:
/// it reads this generated file, which f-confd writes at every apply
/// beside the other artifacts, so a change of port or of auth restarts
/// the unit through the same reconcile that starts dnsmasq.
///
///     # f-digest: ...
///     enabled=1
///     port=9890
///     bind=
///     tls=1
///     auth=0
#ifndef INCLUDE_F_SYSCONFIG_METRICS_H_
#define INCLUDE_F_SYSCONFIG_METRICS_H_

#include <expected>
#include <string>

#include "f/sysconfig/dnsmasq.h"
#include "f/sysconfig/model.h"

namespace f::sysconfig {

/// Where f-confd writes it and f-metrics reads it.
inline constexpr const char* kMetricsConfPath =
    "/etc/f/generated/metrics.conf";

/// Where the passwords of the metrics endpoint are (`user:hash`
/// lines, PBKDF2-SHA256), written by f-confd's `metrics_password` verb.
inline constexpr const char* kMetricsUsersPath = "/etc/f/metrics-users";

/// The file's whole text, digest header included. Pure.
auto PlanMetricsConf(const SystemConfig& cfg) -> std::string;

/// Write it. @returns whether it changed.
auto ApplyMetricsConf(const SystemConfig& cfg, const std::string& path)
    -> std::expected<ApplyReport, Error<BackendError>>;

}  // namespace f::sysconfig

#endif  // INCLUDE_F_SYSCONFIG_METRICS_H_
