/// @file system_backend.cc
/// @brief confd ConfigBackend over the appliance system configuration.

#include "f/confd/system_backend.h"

#include <sys/wait.h>
#include <unistd.h>

#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <optional>
#include <sstream>
#include <utility>

#include "f/sysconfig/artifact.h"
#include "f/sysconfig/chrony.h"
#include "f/sysconfig/metrics.h"
#include "f/sysconfig/retention.h"
#include "f/sysconfig/rsyslog.h"
#include "f/sysconfig/dnsmasq.h"
#include "f/sysconfig/model.h"
#include "f/sysconfig/networkd.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/service_units.h"
#include "f/sysconfig/ssh.h"
#include "f/sysconfig/sysctl.h"
#include "f/sysconfig/validate.h"

namespace f::confd {
namespace {

namespace cc = einheit::cli::confd;
namespace sc = f::sysconfig;

using ApplyFailure = einheit::cli::Error<cc::ApplyError>;

auto Fail(cc::ApplyError code, std::string message) -> ApplyFailure {
  return ApplyFailure{code, std::move(message)};
}

auto ReadWholeFile(const std::string& path)
    -> std::expected<std::string, std::string> {
  std::ifstream in(path, std::ios::in | std::ios::binary);
  if (!in) {
    return std::unexpected(std::format("cannot read {}", path));
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

/// Run a command, returning its combined output. Used only by the
/// default activator; everything else in this file is pure I/O on
/// files the appliance owns.
auto RunCommand(const std::vector<std::string>& argv)
    -> std::pair<int, std::string> {
  int fds[2];
  if (pipe(fds) != 0) return {-1, "pipe failed"};
  pid_t pid = fork();
  if (pid < 0) {
    close(fds[0]);
    close(fds[1]);
    return {-1, "fork failed"};
  }
  if (pid == 0) {
    close(fds[0]);
    dup2(fds[1], STDOUT_FILENO);
    dup2(fds[1], STDERR_FILENO);
    close(fds[1]);
    std::vector<char*> args;
    args.reserve(argv.size() + 1);
    for (const auto& a : argv) {
      args.push_back(const_cast<char*>(a.c_str()));
    }
    args.push_back(nullptr);
    execvp(args[0], args.data());
    _exit(127);
  }
  close(fds[1]);
  std::string out;
  char buf[4096];
  ssize_t n = 0;
  while ((n = read(fds[0], buf, sizeof(buf))) > 0) {
    out.append(buf, static_cast<std::size_t>(n));
  }
  close(fds[0]);
  int status = 0;
  waitpid(pid, &status, 0);
  int rc = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  return {rc, out};
}

auto EndsWith(const std::string& s, const std::string& suffix)
    -> bool {
  return s.size() >= suffix.size() &&
         s.compare(s.size() - suffix.size(), suffix.size(),
                   suffix) == 0;
}

auto FormatDiagnostics(const std::vector<sc::Diagnostic>& diags)
    -> std::string {
  std::string out;
  for (const auto& d : diags) {
    if (d.severity != sc::Severity::kError) continue;
    if (!out.empty()) out += "; ";
    out += d.Format();
  }
  return out;
}

auto Trimmed(std::string s) -> std::string {
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
  return s;
}

/// ssh.service into the state the document asks for, read back from
/// systemd. sshd re-reads its configuration on a reload and keeps the
/// sessions it has; so does a stop (Debian's unit kills only the
/// listener).
auto ActivateSsh(const Activation& act, const std::string& systemctl)
    -> std::expected<std::string, std::string> {
  const std::string unit = sysconfig::kSshUnit;
  // Debian's ssh has a SysV script too, and `systemctl enable|disable`
  // runs update-rc.d for it in the caller: here, a file system where
  // /etc is read-only. systemd's own symlinks are made by PID 1 and
  // need none of that.
  auto ctl = [&](std::vector<std::string> args) {
    args.insert(args.begin(), systemctl);
    args.insert(args.begin(), "SYSTEMCTL_SKIP_SYSV=1");
    args.insert(args.begin(), "env");
    return RunCommand(args);
  };
  auto state = [&] {
    return Trimmed(RunCommand({systemctl, "is-active", unit}).second);
  };
  if (!act.ssh_managed) {
    // f let go: the drop-in is gone, and sshd reads the system's own
    // configuration again. Whether it runs stays as it was.
    if (act.ssh_changed && state() == "active") {
      auto [rc, out] = RunCommand({systemctl, "reload", unit});
      if (rc != 0) {
        return std::unexpected(
            std::format("reloading {} failed ({}): {}", unit, rc, out));
      }
      return std::string("sshd reloaded: f no longer manages it");
    }
    return std::string();
  }
  if (!act.ssh_enabled) {
    auto [rc, out] = ctl({"disable", "--now", unit});
    if (rc != 0) {
      return std::unexpected(
          std::format("stopping {} failed ({}): {}", unit, rc, out));
    }
    const auto now = state();
    if (now == "active") {
      return std::unexpected(std::format("{} is still running", unit));
    }
    return std::string("sshd stopped and disabled (SSH is off; open "
                       "sessions keep going until they end)");
  }
  const bool was = state() == "active";
  (void)ctl({"enable", unit});
  std::string did;
  if (!was) {
    auto [rc, out] = RunCommand({systemctl, "start", unit});
    if (rc != 0) {
      return std::unexpected(
          std::format("starting {} failed ({}): {}", unit, rc, out));
    }
    did = "sshd started";
  } else if (act.ssh_changed) {
    auto [rc, out] = RunCommand({systemctl, "reload", unit});
    if (rc != 0) {
      return std::unexpected(
          std::format("reloading {} failed ({}): {}", unit, rc, out));
    }
    did = "sshd reloaded with f's settings";
  }
  const auto now = state();
  if (now != "active") {
    return std::unexpected(std::format(
        "{} is {} after the change: `journalctl -u ssh` says why", unit,
        now.empty() ? std::string("unknown") : now));
  }
  return did;
}

}  // namespace

auto DefaultActivator(std::string systemctl) -> Activator {
  return [systemctl = std::move(systemctl)](const Activation& act)
             -> std::expected<std::string, std::string> {
    std::string report;
    if (act.journald_changed) {
      // The caps count from journald's next start; its socket keeps
      // every line meanwhile.
      auto [rc, out] =
          RunCommand({"systemctl", "restart", "systemd-journald.service"});
      report += rc == 0 ? "journald restarted with the new caps"
                        : std::format("journald was not restarted ({}): {}",
                                      rc, out);
    }
    if (!act.networkd_changed.empty()) {
      if (!report.empty()) report += "; ";
      auto [rc, out] = RunCommand({"networkctl", "reload"});
      if (rc != 0) {
        return std::unexpected(std::format(
            "networkctl reload failed ({}): {}", rc, out));
      }
      report += "systemd-networkd reloaded";
      // A .link rename cannot be applied to an interface that is
      // already up and carrying the session; say so rather than
      // renaming the port out from under the operator.
      bool link_changed = false;
      for (const auto& p : act.networkd_changed) {
        if (EndsWith(p, ".link")) link_changed = true;
      }
      if (link_changed) {
        report +=
            " (interface name pinning takes effect on next boot)";
      }
    }

    // The units the model implies. This apply owns their lifecycle:
    // a service bound with `set dhcp` is enabled and started here, and
    // one that is no longer bound anywhere is stopped here. Before
    // this, `systemctl enable --now` occurred in firstboot.py and
    // nowhere else, so the unit set was frozen at provisioning time
    // and a service bound afterwards was served by nobody while this
    // report said the configuration had been applied.
    //
    // What follows is read back out of systemd. `try-restart` used to
    // stand here and it exits 0 for a unit it did not touch, which is
    // the whole class of defect: an exit code is a fact about a
    // command, never about a service.
    if (act.model == nullptr) {
      if (!report.empty()) report += "; ";
      report +=
          "the service units were NOT reconciled: this activator was "
          "given no model to derive them from";
    } else {
      sc::ReconcileOptions ropts;
      ropts.ops = sc::RealSystemdOps(systemctl);
      if (act.dnsmasq_changed) {
        ropts.config_changed.push_back("f-dnsmasq.service");
      }
      // f-chrony, not the distribution's chrony.service: the image
      // disables that one as superseded, so restarting it (as this
      // file used to) restarted nothing and then reported the clock
      // as not being learned.
      if (act.chrony_changed) {
        ropts.config_changed.push_back("f-chrony.service");
      }
      if (act.metrics_changed) {
        ropts.config_changed.push_back("f-metrics.service");
      }
      if (act.events_changed) {
        ropts.config_changed.push_back("f-events.service");
      }
      auto services = sc::ReconcileServices(*act.model, ropts);
      auto said = services.Format();
      if (!services.Ok()) {
        // A configuration whose service will not run is not an apply
        // that succeeded with a footnote. `Apply` turns this into
        // "configuration written but NOT live", which is exactly what
        // has happened.
        return std::unexpected(services.FailureDetail());
      }
      if (!said.empty()) {
        if (!report.empty()) report += "; ";
        report += said;
      }
    }
    if (!act.hostname.empty()) {
      auto [rc, out] = RunCommand(
          {"hostnamectl", "set-hostname", act.hostname});
      if (rc != 0) {
        return std::unexpected(std::format(
            "setting the hostname to '{}' failed ({}): {}",
            act.hostname, rc, out));
      }
      if (!report.empty()) report += "; ";
      // Sessions already open keep the old name in their prompt, and
      // an operator who does not know that reads it as the rename
      // having failed.
      report += std::format(
          "hostname is now '{}' (open sessions keep the old one until "
          "they reconnect)", act.hostname);
    }
    if (!act.timezone.empty()) {
      auto [rc, out] = RunCommand(
          {"timedatectl", "set-timezone", act.timezone});
      if (rc != 0) {
        return std::unexpected(std::format(
            "setting the timezone to '{}' failed ({}): {}",
            act.timezone, rc, out));
      }
      if (!report.empty()) report += "; ";
      report += std::format(
          "timezone is now '{}' (timestamps already written keep the "
          "offset they were written with)", act.timezone);
    }
    if (act.ssh_managed || act.ssh_changed) {
      // The accounts first: sshd told to admit a group whose members do
      // not exist yet would refuse the person who just added a key.
      if (act.ssh_sync) {
        if (auto failed = act.ssh_sync()) {
          return std::unexpected(
              std::format("the SSH accounts could not be brought up to "
                          "date: {}",
                          *failed));
        }
      }
      auto said = ActivateSsh(act, systemctl);
      if (!said) return std::unexpected(said.error());
      if (!said->empty()) {
        if (!report.empty()) report += "; ";
        report += *said;
      }
    }
    if (act.rsyslog_changed) {
      // Same trap as chrony: `try-restart` exits 0 on a unit that is
      // not running, so a zero here says the command was issued and
      // nothing about whether anything is forwarding. The state is
      // read back and reported, because "logs are going off the box"
      // is a claim, and this is the only place it can be checked.
      auto [rc, out] =
          RunCommand({"systemctl", "try-restart", "rsyslog.service"});
      if (rc != 0) {
        return std::unexpected(std::format(
            "restarting rsyslog.service failed ({}): {}", rc, out));
      }
      auto [srv_rc, srv_out] =
          RunCommand({"systemctl", "is-active", "rsyslog.service"});
      std::string state = srv_out;
      while (!state.empty() &&
             (state.back() == '\n' || state.back() == '\r')) {
        state.pop_back();
      }
      if (!report.empty()) report += "; ";
      if (state == "active") {
        report += "rsyslog restarted (forwarding live)";
      } else {
        report += "log forwarding is configured but rsyslog is " +
                  state + " — NOTHING is leaving this box";
      }
    }

    if (report.empty()) {
      report = "nothing needed reloading and every service unit was "
               "already in the state the model asks for";
    }
    return report;
  };
}

auto NullActivator() -> Activator {
  return [](const Activation&)
             -> std::expected<std::string, std::string> {
    return "not activated (no activator configured)";
  };
}

SystemBackend::SystemBackend(SystemBackendOptions opts)
    : opts_(std::move(opts)) {
  if (!opts_.activate) {
    opts_.activate = DefaultActivator(opts_.systemctl_path);
  }

  // The baseline is the configuration the box was running when confd
  // first came up. It is what an empty candidate means, so the
  // auto-revert of the very first commit-confirmed has a target. It is
  // recorded on disk: after a restart the file at config_path is
  // whatever the last apply installed, which is exactly not the
  // baseline.
  std::error_code ec;
  std::filesystem::create_directories(opts_.snapshot_dir, ec);
  auto marker =
      std::filesystem::path(opts_.snapshot_dir) / "baseline";
  if (auto existing = ReadWholeFile(marker.string()); existing) {
    baseline_digest_ = *existing;
    while (!baseline_digest_.empty() &&
           (baseline_digest_.back() == '\n' ||
            baseline_digest_.back() == '\r')) {
      baseline_digest_.pop_back();
    }
    return;
  }
  if (auto text = ReadWholeFile(opts_.config_path); text) {
    if (auto d = Snapshot(*text); d) {
      baseline_digest_ = *d;
      (void)sc::InstallArtifact(marker.string(), baseline_digest_);
    }
  }
}

auto SystemBackend::Snapshot(const std::string& text)
    -> std::expected<std::string, std::string> {
  auto digest = sc::BodyDigest(text);
  auto path = std::filesystem::path(opts_.snapshot_dir) /
              (digest + ".yaml");
  auto installed = sc::InstallArtifact(path.string(), text);
  if (!installed) return std::unexpected(installed.error());
  return digest;
}

auto SystemBackend::LoadSnapshot(const std::string& digest) const
    -> std::expected<std::string, std::string> {
  auto path = std::filesystem::path(opts_.snapshot_dir) /
              (digest + ".yaml");
  return ReadWholeFile(path.string());
}

auto SystemBackend::ReadRunning() -> cc::Config {
  cc::Config out;
  auto text = ReadWholeFile(opts_.config_path);
  if (!text) return out;
  auto digest = Snapshot(*text);
  if (!digest) return out;
  out[kConfigKey] = *digest;
  return out;
}

auto SystemBackend::Schema() const
    -> const einheit::cli::schema::Schema& {
  return schema_;
}

auto SystemBackend::LastReport() const -> std::string {
  std::lock_guard<std::mutex> lock(mu_);
  return last_report_;
}

auto SystemBackend::BaselineDigest() const -> std::string {
  return baseline_digest_;
}

auto SystemBackend::EnforceFeatures() -> FeatureReport {
  FeatureReport report;
  report.features = sc::LoadFeatures(opts_.features);
  std::optional<sc::SystemConfig> running;
  if (auto text = ReadWholeFile(opts_.config_path); text) {
    if (auto parsed = sc::ParseSystemConfigString(*text); parsed) {
      running = std::move(*parsed);
    }
  }
  if (running) {
    report.conflicts = sc::CheckFeatures(*running, report.features);
  } else if (!report.features.Ok()) {
    report.conflicts = report.features.errors;
  }
  report.units = sc::EnforceUnitGates(running ? &*running : nullptr,
                                      report.features, opts_.unit_ops);
  return report;
}

auto SystemBackend::Apply(const cc::Candidate& candidate)
    -> std::expected<cc::CommitId, ApplyFailure> {
  // An empty candidate is the runtime's way of saying "revert to
  // before the first commit". For this backend that is the baseline
  // configuration recorded at startup.
  std::string digest;
  if (auto it = candidate.values.find(kConfigKey);
      it != candidate.values.end()) {
    digest = it->second;
  }
  if (digest.empty()) digest = baseline_digest_;
  if (digest.empty()) {
    return std::unexpected(Fail(
        cc::ApplyError::ValidationFailed,
        "no configuration to apply and no baseline recorded"));
  }

  bool force = opts_.force;
  if (auto it = candidate.values.find(kForceKey);
      it != candidate.values.end()) {
    force = it->second == "true" || it->second == "1";
  }

  // Resolve the digest to text. A stored snapshot wins: on a revert
  // the file on disk is the *new* configuration, and the point of the
  // revert is to not use it.
  std::string text;
  if (auto stored = LoadSnapshot(digest); stored) {
    text = *stored;
  } else {
    auto live = ReadWholeFile(opts_.config_path);
    if (!live || sc::BodyDigest(*live) != digest) {
      return std::unexpected(Fail(
          cc::ApplyError::ValidationFailed,
          std::format("no stored configuration for revision {}",
                      digest)));
    }
    text = *live;
    (void)Snapshot(text);
  }

  auto parsed = sc::ParseSystemConfigString(text);
  if (!parsed) {
    return std::unexpected(Fail(
        cc::ApplyError::ValidationFailed,
        FormatDiagnostics(parsed.error().diagnostics)));
  }
  auto validation = sc::Validate(*parsed);
  if (validation.HasErrors()) {
    return std::unexpected(
        Fail(cc::ApplyError::ValidationFailed,
             FormatDiagnostics(validation.diagnostics)));
  }

  // The feature switches are the gate above the document. A candidate
  // that configures something this box has turned off is refused
  // whole, by name, before anything is written: half a document is
  // not a configuration anybody asked for. The units that may not run
  // are stopped all the same, judged against the document that IS
  // running, so that a refusal never leaves a switched-off service
  // answering while somebody works out what to remove.
  const auto features = sc::LoadFeatures(opts_.features);
  if (auto conflicts = sc::CheckFeatures(*parsed, features);
      !conflicts.empty()) {
    std::string message = FormatDiagnostics(conflicts);
    for (const auto& line : EnforceFeatures().units) {
      message += "; " + line;
    }
    return std::unexpected(
        Fail(cc::ApplyError::ValidationFailed, std::move(message)));
  }

  // Nobody locked out of SSH by a change somebody asked for. The way
  // back from a change (a revert, or a rollback to what ran before it)
  // is never refused for it: refusing that would leave the box
  // running what nobody may confirm.
  std::string running_digest;
  if (auto live = ReadWholeFile(opts_.config_path); live) {
    running_digest = sc::BodyDigest(*live);
  }
  {
    std::lock_guard<std::mutex> lock(mu_);
    const bool way_back = !prior_digest_.empty() && digest == prior_digest_;
    if (opts_.ssh_lockout && !way_back && digest != running_digest) {
      if (auto no = opts_.ssh_lockout(parsed->ssh)) {
        return std::unexpected(
            Fail(cc::ApplyError::ValidationFailed, "ssh: " + *no));
      }
    }
  }

  // Derived artifacts first: if one of them refuses, the running
  // configuration file is still the old one.
  sc::NetworkdOptions net_opts;
  net_opts.dir = opts_.networkd_dir;
  net_opts.refuse_on_drift = !force;
  auto net = sc::ApplyNetworkd(*parsed, net_opts);
  if (!net) {
    return std::unexpected(
        Fail(cc::ApplyError::HardwareRejected, net.error()));
  }

  // Forwarding travels with the interfaces, and since 2026-08-15 only
  // the BOOT-TIME FLOOR does. This installs a drop-in that sets
  // `net.ipv4.ip_forward = 0`; the running value is `fd`'s, raised
  // while a compiled bundle is in the packet path and lowered
  // whenever one is not.
  //
  // That is also why a rollback still does not need to undo it, and
  // the reason is now stronger rather than weaker. Nothing here
  // touches the live knob, so no revision of this document — applied
  // or reverted — can turn routing off under an operator whose
  // session depends on it.
  sc::SysctlOptions sysctl_opts;
  sysctl_opts.dir = opts_.sysctl_dir;
  sysctl_opts.proc_dir = opts_.sysctl_proc_dir;
  sysctl_opts.refuse_on_drift = !force;
  auto sysctl = sc::ApplySysctl(*parsed, sysctl_opts);
  if (!sysctl) {
    return std::unexpected(
        Fail(cc::ApplyError::HardwareRejected, sysctl.error()));
  }

  Activation activation;
  // networkd units only. The forwarding drop-in used to be appended
  // here, so a change to it alone ran `networkctl reload` -- which
  // does not read sysctl.d, and on a host whose every port is
  // externally addressed is a reload of somebody else's network that
  // nothing asked for.
  activation.networkd_changed = net->changed;
  activation.model = &*parsed;

  auto plan = sc::PlanDnsmasq(*parsed);
  std::string dnsmasq_note = "no service is bound to a zone";
  if (plan.needed) {
    sc::DnsmasqOptions dm_opts;
    dm_opts.conf_path = opts_.dnsmasq_conf;
    dm_opts.dnsmasq_path = opts_.dnsmasq_path;
    dm_opts.refuse_on_drift = !force;
    auto dm = sc::ApplyDnsmasq(*parsed, dm_opts);
    if (!dm) {
      auto code =
          dm.error().code == sc::BackendError::kToolMissing
              ? cc::ApplyError::Unavailable
              : cc::ApplyError::HardwareRejected;
      return std::unexpected(Fail(code, dm.error().message));
    }
    activation.dnsmasq_changed = dm->changed;
    dnsmasq_note = dm->changed ? "dnsmasq config rewritten"
                               : "dnsmasq config unchanged";
  }

  // The time backend was written, tested and never called. `set ntp`
  // wrote the model and nothing rendered it, so a box told where to
  // get the time went on getting it from wherever it already did --
  // and `show time` reported the truth about a clock nobody had
  // actually configured.
  // Identity is applied the same way everything else is: the model
  // says what it should be, the activator makes it so, and a config
  // written with nothing acting on it is the failure this apply path
  // already had once with chrony.
  // With `addressing: external` the validator has already refused a
  // hostname or timezone (SC083); this is the same promise kept at the
  // one place that runs the commands.
  const bool owns_identity =
      parsed->addressing != sc::Addressing::kExternal;
  if (owns_identity && !parsed->hostname.empty()) {
    char current[256] = {};
    if (::gethostname(current, sizeof(current) - 1) != 0 ||
        parsed->hostname != current) {
      activation.hostname = parsed->hostname;
    }
  }
  if (owns_identity && !parsed->timezone.empty()) {
    std::error_code tz_ec;
    const auto link =
        std::filesystem::read_symlink("/etc/localtime", tz_ec);
    const std::string want = "/usr/share/zoneinfo/" + parsed->timezone;
    if (tz_ec || link.string() != want) {
      activation.timezone = parsed->timezone;
    }
  }

  auto chrony_plan = sc::PlanChrony(*parsed);
  std::string chrony_note = "no time source or server is configured";
  activation.uses_time = chrony_plan.needed;
  if (chrony_plan.needed) {
    sc::ChronyOptions ch_opts;
    ch_opts.conf_path = opts_.chrony_conf;
    ch_opts.refuse_on_drift = !force;
    auto ch = sc::ApplyChrony(*parsed, ch_opts);
    if (!ch) {
      auto code = ch.error().code == sc::BackendError::kToolMissing
                      ? cc::ApplyError::Unavailable
                      : cc::ApplyError::HardwareRejected;
      return std::unexpected(Fail(code, ch.error().message));
    }
    activation.chrony_changed = ch->changed;
    chrony_note = ch->changed ? "chrony config rewritten"
                              : "chrony config unchanged";
  }

  // Log forwarding. Applied unconditionally rather than behind a
  // `needed` gate like chrony, because removing the last collector
  // has to take the artifact with it — a config still forwarding to
  // a decommissioned collector is worse than one forwarding nowhere.
  {
    sc::RsyslogOptions rs_opts;
    rs_opts.conf_path = opts_.rsyslog_conf;
    rs_opts.refuse_on_drift = !force;
    auto rs = sc::ApplyRsyslog(*parsed, rs_opts);
    if (!rs) {
      return std::unexpected(Fail(cc::ApplyError::HardwareRejected,
                                  rs.error().message));
    }
    activation.rsyslog_changed = rs->changed;
  }

  // sshd, when the document hands it to f. Checked with `sshd -t`
  // where it lies, and taken back if sshd refuses it.
  {
    const bool any_key = opts_.ssh_any_key && opts_.ssh_any_key();
    sc::SshdOptions ssh_opts;
    ssh_opts.conf_path = opts_.sshd_conf;
    ssh_opts.authorized_dir = opts_.ssh_authorized_dir;
    ssh_opts.check = opts_.sshd_check;
    ssh_opts.refuse_on_drift = !force;
    auto sshd = sc::ApplySshd(*parsed, any_key, ssh_opts);
    if (!sshd) {
      return std::unexpected(Fail(cc::ApplyError::HardwareRejected,
                                  sshd.error().message));
    }
    activation.ssh_managed = sshd->plan.managed;
    activation.ssh_enabled = sshd->plan.enabled;
    activation.ssh_changed = sshd->changed;
    activation.ssh_sync = opts_.ssh_sync;
  }

  // f-metrics' settings: written always, so that turning metrics off
  // is read by a unit that is still starting, and a port change
  // restarts it.
  {
    const auto path =
        !opts_.metrics_conf.empty()
            ? opts_.metrics_conf
            : (std::filesystem::path(opts_.dnsmasq_conf).parent_path() /
               "metrics.conf")
                  .string();
    auto mc = sc::ApplyMetricsConf(*parsed, path);
    if (!mc) {
      return std::unexpected(Fail(cc::ApplyError::HardwareRejected,
                                  mc.error().message));
    }
    activation.metrics_changed = mc->changed;
  }

  // f-events' settings, beside them: which streams it writes.
  {
    const auto path =
        (std::filesystem::path(opts_.dnsmasq_conf).parent_path() /
         "events.conf")
            .string();
    auto ev = sc::InstallArtifact(path, sc::PlanEventsConf(*parsed));
    if (!ev) {
      return std::unexpected(
          Fail(cc::ApplyError::HardwareRejected, ev.error()));
    }
    activation.events_changed = *ev;
  }

  // journald's caps, from logging.retention.
  if (!opts_.journald_conf.empty()) {
    auto jd = sc::InstallArtifact(
        opts_.journald_conf,
        sc::PlanJournald(sc::ResolveRetention(parsed->retention)));
    if (!jd) {
      return std::unexpected(
          Fail(cc::ApplyError::HardwareRejected, jd.error()));
    }
    activation.journald_changed = *jd;
  }

  // The configuration itself becomes the running one only once
  // everything derived from it is on disk.
  auto installed = sc::InstallArtifact(opts_.config_path, text);
  if (!installed) {
    return std::unexpected(
        Fail(cc::ApplyError::PartialApply,
             std::format("artifacts written but {} not updated: {}",
                         opts_.config_path, installed.error())));
  }

  // On to off. The document agrees with the switches, so what is left
  // to stop is a unit every one of whose features is off. Stopped
  // here, before the reconcile, so that the line says why: "the model
  // no longer binds it" would be true and would not be the reason.
  const auto gated =
      sc::EnforceUnitGates(&*parsed, features, opts_.unit_ops);

  auto activated = opts_.activate(activation);
  if (!activated) {
    // Written but not live. That is a real, distinct state and the
    // operator has to hear about it, so it is an error rather than a
    // footnote on a success.
    return std::unexpected(Fail(
        cc::ApplyError::PartialApply,
        std::format("configuration written but NOT live: {}",
                    activated.error())));
  }

  std::string report = std::format(
      "revision {}: {} networkd unit(s) written, {}; {}", digest,
      net->changed.size(), dnsmasq_note, *activated);
  for (const auto& line : gated) report += "; " + line;
  if (!features.source.empty()) {
    report += "; features: " + features.Summary();
  }
  const auto ownership = sc::DescribeAddressing(*parsed);
  if (!ownership.host_owns.empty()) {
    report += "; " + ownership.host_owns;
    if (!net->removed.empty()) {
      // Removing the units f wrote earlier is f cleaning up its own
      // files. Reloading networkd so the host's units take over would
      // be f acting on the host's network, which is the one thing
      // this mode promises not to do.
      report += std::format(
          "; {} networkd unit(s) f wrote earlier were removed, and "
          "stop applying when the host next reloads networkd or "
          "boots",
          net->removed.size());
    }
  }
  {
    std::lock_guard<std::mutex> lock(mu_);
    last_report_ = report;
    if (running_digest != digest) prior_digest_ = running_digest;
  }
  // Snapshots nothing needs any more: neither the commit history nor a
  // confirm window names them, and they are not among the newest.
  {
    const auto state =
        std::filesystem::path(opts_.snapshot_dir).parent_path().string();
    const auto pruned = sc::PruneSnapshots(
        opts_.snapshot_dir,
        sc::ResolveRetention(parsed->retention).snapshots,
        sc::DigestsNamedIn(state, opts_.snapshot_dir));
    if (!pruned.removed.empty()) {
      std::lock_guard<std::mutex> lock(mu_);
      last_report_ += std::format("; {} old snapshot(s) removed",
                                  pruned.removed.size());
    }
  }
  return ++generation_;
}

}  // namespace f::confd
