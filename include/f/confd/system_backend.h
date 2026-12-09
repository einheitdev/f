/// @file system_backend.h
/// @brief The appliance system configuration as a confd ConfigBackend.
///
/// `apply system` changes the box's own network: interface names,
/// addresses, which zone a port lives in, which zone DHCP answers on.
/// Every one of those can sever the operator's access to the box they
/// are changing. That is precisely what commit-confirmed exists for —
/// apply, start a timer, and if nobody confirms within the window, put
/// the previous configuration back.
///
/// The timer has to outlive the session that armed it, or it protects
/// nothing: a CLI over SSH dies with the SSH connection, which is the
/// very failure being guarded against. confd's Runtime already owns a
/// correct, durable, restart-surviving implementation of that timer —
/// this class is the other half of its seam: what "apply" means for
/// the f appliance.
///
/// The candidate is one key, `system.config`, whose value is the digest
/// of a system configuration. The text itself lives in a
/// content-addressed snapshot directory, because confd's durable store
/// holds single-token values and a YAML document is not one. That
/// indirection is also what makes a revert exact: the previous
/// revision is restored byte-for-byte, not re-derived.

#ifndef INCLUDE_F_CONFD_SYSTEM_BACKEND_H_
#define INCLUDE_F_CONFD_SYSTEM_BACKEND_H_

#include <chrono>
#include <expected>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "einheit/cli/confd/config_backend.h"
#include "einheit/cli/schema.h"
#include "f/sysconfig/features.h"
#include "f/sysconfig/model.h"
#include "f/sysconfig/service_units.h"

namespace f::confd {

/// The candidate key naming what to install: the digest of a system
/// configuration held in the snapshot store.
inline constexpr const char* kConfigKey = "system.config";

/// Optional candidate key, "true" to overwrite generated artifacts
/// that were edited by hand instead of refusing. It is per-revision
/// rather than per-daemon so `apply system force` stays an operator
/// decision. Note the consequence: an auto-revert re-applies the
/// previous revision with *that* revision's setting, so a hand edit
/// made during a confirm window can block the revert. The generated
/// files say not to edit them for exactly this reason.
inline constexpr const char* kForceKey = "system.force";

/// What an apply changed, handed to the activator so it only disturbs
/// the services whose inputs actually moved.
struct Activation {
  /// networkd unit files written by this apply.
  std::vector<std::string> networkd_changed;
  /// True when the generated dnsmasq artifact changed.
  bool dnsmasq_changed = false;
  /// The configuration being made live. The activator owns the
  /// lifecycle of the units this model implies — enabling and starting
  /// what it binds, stopping what it no longer binds — so it needs the
  /// model, not a flag derived from it. See
  /// `f/sysconfig/service_units.h` for why the apply path owns this.
  ///
  /// Without it, an inactive `f-dnsmasq` cannot be read: on a box that
  /// serves neither it is correct and expected, and on a box whose
  /// operator has just bound a DHCP range to a zone it means the
  /// service they asked for is being served by nobody. Those are
  /// opposite facts and the report used to give them the same words.
  bool serves_dhcp_or_dns = false;
  /// True when the generated chrony artifact changed.
  bool chrony_changed = false;
  /// True when the rsyslog forwarding config was rewritten and the
  /// daemon needs restarting to pick it up.
  bool rsyslog_changed = false;
  /// True when f-metrics' settings file changed: the unit restarts.
  bool metrics_changed = false;
  /// True when f-events' settings file changed: the unit restarts.
  bool events_changed = false;
  /// True when journald's drop-in changed: journald restarts.
  bool journald_changed = false;
  /// True when the model names a time source or serves time.
  ///
  /// Same reason as `serves_dhcp_or_dns`: a chronyd that is inactive
  /// on a box configured to learn the time is a fault, and on a box
  /// configured to learn it from nowhere it is correct. Those are
  /// opposite facts and they must not read the same.
  bool uses_time = false;
  /// The name the model wants this box to have, when it differs from
  /// the one it has now. Empty means no rename is due.
  std::string hostname;
  /// The zone the model wants, when it differs from the current one.
  std::string timezone;
  /// sshd (f/sysconfig/ssh.h): the document has `ssh:`.
  bool ssh_managed = false;
  /// ...and `enabled` is on.
  bool ssh_enabled = false;
  /// The drop-in was written or removed by this apply.
  bool ssh_changed = false;
  /// Bring the OS accounts of console users with keys up to date
  /// (`f-ssh-sync.service`), before sshd is told. Returns why it
  /// failed, or nothing. Empty: not asked.
  std::function<std::optional<std::string>()> ssh_sync;
  /// Null only in a test that has nothing to reconcile; the activator
  /// then says it did not look rather than implying it found nothing.
  const sysconfig::SystemConfig* model = nullptr;
  /// The document asks rsyslog to forward (its fragment exists).
  bool rsyslog_wanted = false;
  /// The service units this change touches
  /// (f/sysconfig/service_module.h). Only these are acted on, and only
  /// their state can fail the activation; every other unit is reported
  /// and left as it is. Unset: every unit is in the change, for a
  /// caller that cannot tell (a test building an Activation by hand).
  std::optional<std::vector<std::string>> touched;
  /// Do every step and report every failure instead of stopping at the
  /// first: the activation of a revert, which has nowhere further back
  /// to go and must put back as much as it can.
  bool best_effort = false;
};

/// Makes written artifacts take effect. Returns a description of what
/// it ran (shown to the operator), or why it could not. Injected so a
/// test can prove activation was requested without reconfiguring the
/// host's network.
using Activator = std::function<
    std::expected<std::string, std::string>(const Activation&)>;

/// The activator used on the appliance: reloads systemd-networkd, and
/// brings the units the model implies into the state it implies —
/// reporting what systemd says afterwards, never what was asked for.
/// @param systemctl Path to systemctl. A test points it at a stub.
/// @param settle How long a unit just (re)started is given before it
///     is read back again; see `ReconcileOptions::settle`.
auto DefaultActivator(
    std::string systemctl = "systemctl",
    std::chrono::milliseconds settle = std::chrono::milliseconds(0))
    -> Activator;

/// An activator that does nothing and says so. For hosts where the
/// operator activates by hand (and for tests).
auto NullActivator() -> Activator;

/// Where the backend reads and writes.
struct SystemBackendOptions {
  /// The running system configuration.
  std::string config_path = "/etc/f/system.yaml";
  /// Content-addressed store of every configuration ever applied.
  std::string snapshot_dir = "/var/lib/f/confd/snapshots";
  /// Generated dnsmasq artifact.
  std::string dnsmasq_conf = "/etc/f/generated/dnsmasq.conf";
  std::string chrony_conf = "/etc/chrony/f-generated.conf";
  std::string rsyslog_conf = "/etc/rsyslog.d/10-f-remote.conf";
  /// journald's drop-in (logging.retention). Empty: not written (a
  /// test, --no-activate).
  std::string journald_conf;
  /// f-metrics' settings (f/sysconfig/metrics.h). Empty: beside
  /// `dnsmasq_conf`, in the generated directory.
  std::string metrics_conf;
  /// sshd's drop-in (f/sysconfig/ssh.h), and where f's authorized_keys
  /// files are.
  std::string sshd_conf = "/etc/ssh/sshd_config.d/10-f.conf";
  std::string ssh_authorized_dir = "/etc/f/ssh/authorized_keys";
  /// `sshd -t`, run with the drop-in in place. Empty: no check.
  std::function<std::pair<int, std::string>()> sshd_check;
  /// Whether any account sshd would admit has a key: what an unstated
  /// `password` resolves by. Empty: none has.
  std::function<bool()> ssh_any_key;
  /// Why a document's `ssh:` would leave nobody able to sign in, or
  /// nothing (`SshLockout` over the key store). Asked for an apply a
  /// client wants, never for the way back from one. Empty: not asked.
  std::function<std::optional<std::string>(const sysconfig::SshService&)>
      ssh_lockout;
  /// The account sync, handed to the activator.
  std::function<std::optional<std::string>()> ssh_sync;
  /// dnsmasq binary, used for its own config check.
  std::string dnsmasq_path = "/usr/sbin/dnsmasq";
  /// chronyd and rsyslogd, for theirs.
  std::string chronyd_path = "/usr/sbin/chronyd";
  std::string rsyslogd_path = "/usr/sbin/rsyslogd";
  /// Generated networkd unit directory.
  std::string networkd_dir = "/etc/systemd/network";
  /// Generated sysctl drop-in directory. The forwarding setting lives
  /// here because a router that does not forward is a configuration
  /// fault, not a deployment note.
  std::string sysctl_dir = "/etc/sysctl.d";
  /// Where the live kernel knobs are written. A test points this at a
  /// temp tree; nothing else should.
  std::string sysctl_proc_dir = "/proc/sys";
  /// Discard hand edits to generated artifacts instead of refusing.
  bool force = false;
  /// Path to systemctl, for the default activator. A test bench points
  /// it at a stub; nothing else should.
  std::string systemctl_path = "systemctl";
  /// What the default activator gives a unit it just (re)started before
  /// it reads its state a second time.
  std::chrono::milliseconds settle = std::chrono::milliseconds(1500);
  /// How the written artifacts are made live. Defaults to
  /// DefaultActivator(systemctl_path, settle).
  Activator activate;
  /// Where the feature switches are read from, on every apply: a
  /// switch thrown by root is in force at the next apply without a
  /// restart.
  sysconfig::FeaturePaths features;
  /// How a unit whose feature is off is stopped. Empty by default, so
  /// that a backend built in a test or with `--no-activate` asks
  /// systemd nothing; f-confd sets `RealSystemdOps`.
  sysconfig::SystemdOps unit_ops;
};

/// What the feature switches mean for the box as it is now.
struct FeatureReport {
  /// The switches, resolved.
  sysconfig::FeatureSet features;
  /// What the running system.yaml configures that is off. While this
  /// is not empty every apply of that document is refused.
  std::vector<sysconfig::Diagnostic> conflicts;
  /// One line per service unit that was stopped because it may not
  /// run, or that should have been and could not be.
  std::vector<std::string> units;
};

/// confd's product seam for the appliance system configuration.
/// Thread-safe: the runtime calls Apply from a client thread and from
/// its own revert timer.
class SystemBackend final
    : public einheit::cli::confd::ConfigBackend {
 public:
  explicit SystemBackend(SystemBackendOptions opts);
  ~SystemBackend() override = default;

  /// Install the configuration named by the candidate's digest:
  /// validate it, write the derived networkd/dnsmasq artifacts, make
  /// the configuration itself the running one, and activate. An empty
  /// candidate means the baseline — the configuration found on the box
  /// when confd first started — so the auto-revert of a first-ever
  /// commit has somewhere to go.
  auto Apply(const einheit::cli::confd::Candidate& candidate)
      -> std::expected<einheit::cli::confd::CommitId,
                       einheit::cli::Error<
                           einheit::cli::confd::ApplyError>> override;

  /// The configuration on disk right now, as a one-key candidate.
  auto ReadRunning() -> einheit::cli::confd::Config override;

  auto Schema() const
      -> const einheit::cli::schema::Schema& override;

  /// Hold the running box to the feature switches: read them, name
  /// what the running system.yaml configures that is off, and stop
  /// the service units that may not run. f-confd calls this when it
  /// starts, which is what makes a switch thrown while the box was
  /// down, or between applies, take effect without one.
  ///
  /// Only services fail closed. Addresses, VLANs, zones and the
  /// hostname stay as they were last applied: taking an address away
  /// from a running box because a file changed is how a box is lost,
  /// and the refusal of every further apply is what makes somebody
  /// clean the document.
  auto EnforceFeatures() -> FeatureReport;

  /// What the last successful Apply actually did, in the words the
  /// operator should see (which units were written, what was
  /// reloaded). Empty before the first apply.
  auto LastReport() const -> std::string;

  /// Digest of the baseline configuration — what an empty candidate
  /// resolves to. Exposed for tests and status.
  auto BaselineDigest() const -> std::string;

  /// Record `text` in the snapshot store and return its digest, so a
  /// candidate can name a configuration that is not (yet) the file on
  /// disk.
  auto Snapshot(const std::string& text)
      -> std::expected<std::string, std::string>;

 private:
  auto LoadSnapshot(const std::string& digest) const
      -> std::expected<std::string, std::string>;

  /// Where the digest of the document this daemon last made live is
  /// kept, and that document. A change is measured against it.
  auto AppliedMarker() const -> std::string;
  auto AppliedText() const -> std::expected<std::string, std::string>;

  /// Why `Install` stopped, and whether it had written anything yet.
  struct InstallFailure {
    einheit::cli::confd::ApplyError code;
    std::string message;
    /// Something on disk or in the running system had already changed,
    /// so the way out is to put the prior document back.
    bool wrote = false;
  };

  /// Make `next` the running document: check the touched services,
  /// write every artifact, install the document, activate. The steps
  /// after the checks are the part a revert repeats with the roles of
  /// the two documents swapped.
  /// @param prior The document running before; null when none is.
  /// @param revert This is the way back from a failed change: drift
  ///     is overwritten and every failure is reported, none refused.
  auto Install(const sysconfig::SystemConfig& next,
               const std::string& text,
               const sysconfig::SystemConfig* prior, bool force,
               bool revert)
      -> std::expected<std::string, InstallFailure>;

  SystemBackendOptions opts_;
  einheit::cli::schema::Schema schema_;
  std::string baseline_digest_;
  /// The configuration that was running before the last apply: an
  /// apply of it is the way back (a revert or a rollback to it).
  std::string prior_digest_;
  mutable std::mutex mu_;
  std::string last_report_;
  einheit::cli::confd::CommitId generation_ = 0;
};

}  // namespace f::confd

#endif  // INCLUDE_F_CONFD_SYSTEM_BACKEND_H_
