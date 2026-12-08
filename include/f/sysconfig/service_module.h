/// @file service_module.h
/// @brief The one shape every system service f configures takes, and
///     the rule that a change is judged by what it touches.
///
/// Read docs/architecture.md ("System services are islands") first.
/// The short version, and the reason this file exists: pfSense keeps
/// one configuration and a filter reload that also regenerates every
/// package's configuration, so a broken HAProxy configuration can stop
/// rules from loading, block unrelated changes or take the box down.
/// f must not be able to do that, so a service is a module with
///
///   - a declared section of system.yaml (`render` reads only it),
///   - a generator (`render`), producing one artifact,
///   - a validator (`check`), the service's OWN checker, run over the
///     candidate artifact before anything is replaced,
///   - a unit, whose state read back out of systemd is its health
///     check (`ReconcileServices`, `ClassifyState`),
///   - a feature switch (f/sysconfig/features.h, by unit name),
///
/// and nothing else. A module has no hook into fd, the policy compiler
/// or another module. The ports it serves are admitted by the policy,
/// through the policy pipeline, like any other port.
///
/// `PlanModuleChanges` decides which modules a change TOUCHES. Only
/// those are validated, written, restarted and judged; an untouched
/// module's file is not rewritten, its checker is not run, its unit is
/// not started, restarted or stopped, and its state is reported but
/// never the reason a change is refused. A change that touches a module
/// whose unit was already failing is judged on the result, so the
/// change that fixes a broken service is the change that applies.

#ifndef INCLUDE_F_SYSCONFIG_SERVICE_MODULE_H_
#define INCLUDE_F_SYSCONFIG_SERVICE_MODULE_H_

#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "f/sysconfig/artifact.h"
#include "f/sysconfig/dnsmasq.h"
#include "f/sysconfig/model.h"

namespace f::sysconfig {

/// What one module asks of the box, for one document.
struct ModuleRender {
  /// The document wants the service running.
  bool wanted = false;
  /// The artifact should exist, with `content`. False: the module
  /// writes nothing for this document (see `remove_when_unused`).
  bool has_artifact = false;
  /// The whole generated file, digest header included.
  std::string content;
};

/// One system service, in the shape every service takes.
struct ServiceModule {
  /// Short name, e.g. "dnsmasq". Used in every message about it.
  std::string name;
  /// Its systemd unit.
  std::string unit;
  /// True when the unit is f's own (f-dnsmasq, f-chrony): f enables it
  /// when the document wants it and disables it when not. False for a
  /// distribution unit f only adds a fragment to (rsyslog, sshd): f
  /// never stops or disables it, because the box needs it for more
  /// than what f asked of it.
  bool owns_unit = true;
  /// Where the generated artifact lives.
  std::string artifact;
  /// Remove the artifact when the document no longer asks for one.
  /// Right where the file's presence is the configuration (an rsyslog
  /// fragment forwards for as long as it exists); not needed where the
  /// unit is stopped instead.
  bool remove_when_unused = false;
  /// The generator. Reads only this module's section of the document.
  std::function<ModuleRender(const SystemConfig&)> render;
  /// The service's own checker over a candidate artifact, run before
  /// the artifact replaces anything. Returns the checker's words, or
  /// why it refused (kToolRejected) or could not run (kToolMissing).
  std::function<std::expected<std::string, Error<BackendError>>(
      const std::string& content)>
      check;
};

/// Where the standard modules write and which binaries check them.
/// The defaults are the appliance's; a test points them elsewhere.
struct ModulePaths {
  std::string dnsmasq_conf = "/etc/f/generated/dnsmasq.conf";
  std::string dnsmasq_path = "/usr/sbin/dnsmasq";
  std::string chrony_conf = "/etc/chrony/f-generated.conf";
  std::string chronyd_path = "/usr/sbin/chronyd";
  std::string rsyslog_conf = "/etc/rsyslog.d/10-f-remote.conf";
  std::string rsyslogd_path = "/usr/sbin/rsyslogd";
};

/// dnsmasq (DHCP and DNS), chrony (time) and rsyslog (log forwarding),
/// in a stable order. A new service is one more entry here; nothing in
/// the apply path names a service.
auto StandardModules(const ModulePaths& paths = {})
    -> std::vector<ServiceModule>;

/// Whether, and why, one change touches one module.
struct ModuleChange {
  std::string name;
  std::string unit;
  bool owns_unit = true;
  std::string artifact;
  /// This change is about this module: it is validated, written,
  /// acted on and judged. False: left exactly as it is.
  bool touched = false;
  /// Why it is touched, for the report ("its configuration changed").
  std::string why;
  /// What the new document asks.
  ModuleRender next;
  /// The document running before this change wanted it.
  bool was_wanted = false;
  /// The artifact on disk against `next.content`.
  DriftKind drift = DriftKind::kNone;
};

/// Which modules a change from `prior` to `next` touches.
///
/// A module is touched when its section renders differently
/// (`render(prior)` against `render(next)`, content and wanted alike),
/// when its artifact on disk is missing or stale against what `next`
/// renders (an upgrade of f that changes a generator), or when
/// `touch_all` is set (`apply system force`, the repair). A file edited
/// by hand in a module the change does not touch stays as it is and is
/// reported, never overwritten.
/// @param prior The running document; null when there is none, which
///     touches every module.
auto PlanModuleChanges(const std::vector<ServiceModule>& modules,
                       const SystemConfig* prior,
                       const SystemConfig& next, bool touch_all)
    -> std::vector<ModuleChange>;

/// Why a module's change cannot go ahead.
struct ModuleRefusal {
  std::string module;
  BackendError code = BackendError::kToolRejected;
  std::string message;
};

/// Run every touched module's checks, writing nothing. A hand-edited
/// artifact is refused unless `force`, or unless the service's own
/// checker refuses the file on disk (an edit that broke the service is
/// nothing worth keeping, and refusing it would make the change that
/// repairs the service impossible). Untouched modules are not looked
/// at. Returns the first refusal, naming the module.
/// @param notes Receives one line per hand edit that will be replaced.
auto CheckModuleChanges(const std::vector<ServiceModule>& modules,
                        const std::vector<ModuleChange>& changes,
                        bool force, std::vector<std::string>* notes)
    -> std::expected<void, ModuleRefusal>;

/// Write (or remove) the artifact of every touched module. Returns the
/// units whose artifact changed on disk, i.e. the ones to restart.
auto WriteModuleChanges(const std::vector<ServiceModule>& modules,
                        const std::vector<ModuleChange>& changes)
    -> std::expected<std::vector<std::string>, ModuleRefusal>;

/// The units of the touched modules.
auto TouchedUnits(const std::vector<ModuleChange>& changes)
    -> std::vector<std::string>;

/// One line per untouched module whose artifact was edited by hand:
/// what the change left alone, so it is said rather than discovered.
auto UntouchedDrift(const std::vector<ModuleChange>& changes)
    -> std::vector<std::string>;

/// The unit of one of f's service modules, by the name the CLI and the
/// console use (`dnsmasq`, `chrony`, `rsyslog`, `ssh`) or by its unit;
/// nothing for any other name. What `restart service` may restart.
auto ServiceModuleUnit(const std::string& name)
    -> std::optional<std::string>;

/// rsyslog's own check, `rsyslogd -N1 -f <file>`, over `content`.
auto CheckWithRsyslog(const std::string& content,
                      const std::string& rsyslogd_path)
    -> std::expected<std::string, Error<BackendError>>;

}  // namespace f::sysconfig

#endif  // INCLUDE_F_SYSCONFIG_SERVICE_MODULE_H_
