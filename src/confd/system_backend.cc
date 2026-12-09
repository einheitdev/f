/// @file system_backend.cc
/// @brief confd ConfigBackend over the appliance system configuration.

#include "f/confd/system_backend.h"

#include <sys/wait.h>
#include <unistd.h>

#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <algorithm>
#include <optional>
#include <set>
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
#include "f/sysconfig/service_module.h"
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
    // This change is about sshd, so one systemd gave up on gets its
    // chance (the same as every other module's unit).
    (void)RunCommand({systemctl, "reset-failed", unit});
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

auto DefaultActivator(std::string systemctl,
                      std::chrono::milliseconds settle) -> Activator {
  return [systemctl = std::move(systemctl),
          settle](const Activation& act)
             -> std::expected<std::string, std::string> {
    std::string report;
    // Every step that went wrong. Outside a revert the first one ends
    // the activation, and `Apply` puts the prior document back; in a
    // revert every step is still taken, because there is nowhere
    // further back to go.
    std::vector<std::string> failed;
    auto say = [&report](const std::string& line) {
      if (line.empty()) return;
      if (!report.empty()) report += "; ";
      report += line;
    };
    auto fail = [&](std::string why) -> bool {
      failed.push_back(std::move(why));
      return !act.best_effort;
    };
    auto failure = [&]() -> std::string {
      std::string out;
      for (const auto& f : failed) out += (out.empty() ? "" : "; ") + f;
      return out;
    };

    if (!act.networkd_changed.empty()) {
      if (!report.empty()) report += "; ";
      auto [rc, out] = RunCommand({"networkctl", "reload"});
      if (rc != 0) {
        if (fail(std::format("networkctl reload failed ({}): {}", rc,
                             out))) {
          return std::unexpected(failure());
        }
      } else {
        std::string line = "systemd-networkd reloaded";
        // A .link rename cannot be applied to an interface that is
        // already up and carrying the session; say so rather than
        // renaming the port out from under the operator.
        for (const auto& path : act.networkd_changed) {
          if (EndsWith(path, ".link")) {
            line += " (interface name pinning takes effect on next "
                    "boot)";
            break;
          }
        }
        say(line);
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
    //
    // ONLY THE UNITS THIS CHANGE TOUCHES are acted on and judged
    // (docs/architecture.md, "System services are islands"). Until
    // 2026-12 every unit the model implied was, so a dnsmasq that was
    // already failing refused an interface address or a route as
    // "configuration written but NOT live": one broken service held
    // every unrelated change of the box hostage, which is the pfSense
    // failure this design exists to rule out.
    if (act.model == nullptr) {
      say("the service units were NOT reconciled: this activator was "
          "given no model to derive them from");
    } else {
      sc::ReconcileOptions ropts;
      ropts.ops = sc::RealSystemdOps(systemctl);
      ropts.settle = settle;
      if (act.touched) {
        ropts.touched =
            std::set<std::string>(act.touched->begin(), act.touched->end());
      }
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
      // Log forwarding, through the same judgement. rsyslog is the
      // distribution's unit: f restarts it onto a changed fragment and
      // never stops it.
      services.units.push_back(sc::ReconcileSharedUnit(
          "rsyslog.service", "log forwarding (rsyslog)",
          act.rsyslog_wanted,
          act.touched ? std::ranges::find(*act.touched,
                                          "rsyslog.service") !=
                                act.touched->end()
                      : act.rsyslog_changed,
          ropts));
      // A configuration whose service will not run is not an apply
      // that succeeded with a footnote. `Apply` takes the change back
      // and says which service refused it.
      if (!services.Ok()) {
        if (fail(services.FailureDetail())) {
          return std::unexpected(failure());
        }
      }
      say(services.Format());
    }
    if (act.journald_changed) {
      // The caps count from journald's next start; its socket keeps
      // every line meanwhile. Not a reason to refuse a change.
      auto [rc, out] =
          RunCommand({"systemctl", "restart", "systemd-journald.service"});
      say(rc == 0 ? std::string("journald restarted with the new caps")
                  : std::format("journald was not restarted ({}): {}", rc,
                                out));
    }
    if (!act.hostname.empty()) {
      auto [rc, out] = RunCommand(
          {"hostnamectl", "set-hostname", act.hostname});
      if (rc != 0) {
        if (fail(std::format("setting the hostname to '{}' failed ({}): "
                             "{}",
                             act.hostname, rc, out))) {
          return std::unexpected(failure());
        }
      } else {
        // Sessions already open keep the old name in their prompt, and
        // an operator who does not know that reads it as the rename
        // having failed.
        say(std::format(
            "hostname is now '{}' (open sessions keep the old one until "
            "they reconnect)",
            act.hostname));
      }
    }
    if (!act.timezone.empty()) {
      auto [rc, out] = RunCommand(
          {"timedatectl", "set-timezone", act.timezone});
      if (rc != 0) {
        if (fail(std::format("setting the timezone to '{}' failed ({}): "
                             "{}",
                             act.timezone, rc, out))) {
          return std::unexpected(failure());
        }
      } else {
        say(std::format(
            "timezone is now '{}' (timestamps already written keep the "
            "offset they were written with)",
            act.timezone));
      }
    }

    // sshd, when this change is about it. Before, every apply of a
    // document with `ssh:` synced the accounts, started or reloaded
    // sshd and failed unless it was active afterwards, so an sshd that
    // was down (or an account sync that failed) refused a route.
    const bool ssh_touched =
        act.touched ? std::ranges::find(*act.touched, sc::kSshUnit) !=
                          act.touched->end()
                    : act.ssh_managed || act.ssh_changed;
    if (ssh_touched && (act.ssh_managed || act.ssh_changed)) {
      // The accounts first: sshd told to admit a group whose members do
      // not exist yet would refuse the person who just added a key.
      std::optional<std::string> sync_failed;
      if (act.ssh_sync) sync_failed = act.ssh_sync();
      if (sync_failed) {
        if (fail(std::format("the SSH accounts could not be brought up "
                             "to date: {}",
                             *sync_failed))) {
          return std::unexpected(failure());
        }
      } else {
        auto said = ActivateSsh(act, systemctl);
        if (!said) {
          if (fail(said.error())) return std::unexpected(failure());
        } else {
          say(*said);
        }
      }
    } else if (act.ssh_managed && act.model != nullptr) {
      // Not part of this change: its state is said when it is bad, and
      // decides nothing.
      sc::ReconcileOptions look;
      look.ops = sc::RealSystemdOps(systemctl);
      look.ops.act = nullptr;
      const auto o = sc::ReconcileSharedUnit(
          sc::kSshUnit, "SSH (sshd)", act.ssh_enabled, false, look);
      if (!o.Silent()) say(o.Summary());
    }

    if (!failed.empty()) return std::unexpected(failure());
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
    opts_.activate = DefaultActivator(opts_.systemctl_path, opts_.settle);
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

  // The document running now: what this change is measured against,
  // and where the box goes back to if the change fails part-way. That
  // is the one this daemon last made live, not the file: the CLI
  // writes system.yaml before it hands the change over, and measured
  // against the file every change would touch nothing.
  std::optional<sc::SystemConfig> prior;
  std::string prior_text;
  if (auto applied = AppliedText(); applied) {
    prior_text = *applied;
    if (auto p = sc::ParseSystemConfigString(*applied); p) {
      prior = std::move(*p);
    }
  }

  // Nobody locked out of SSH by a change somebody asked for. The way
  // back from a change (a revert, or a rollback to what ran before it)
  // is never refused for it: refusing that would leave the box
  // running what nobody may confirm. "Running" is the document this
  // daemon last made live (the CLI writes system.yaml before it hands
  // the change over, so the file is already the new one).
  const std::string running_digest =
      prior_text.empty() ? std::string() : sc::BodyDigest(prior_text);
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

  auto done =
      Install(*parsed, text, prior ? &*prior : nullptr, force, false);
  if (done) {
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
    std::lock_guard<std::mutex> lock(mu_);
    if (running_digest != digest) prior_digest_ = running_digest;
    return ++generation_;
  }

  const auto& failure = done.error();
  if (!failure.wrote) {
    return std::unexpected(Fail(failure.code, failure.message));
  }
  // It failed after something had changed. What the operator submitted
  // together is applied together or not at all, so the prior document
  // is put back the same way this one was put in.
  if (!prior) {
    return std::unexpected(Fail(
        cc::ApplyError::PartialApply,
        std::format("configuration written but NOT live: {}; there was "
                    "no running configuration to go back to",
                    failure.message)));
  }
  auto back = Install(*prior, prior_text, &*parsed, true, true);
  if (!back) {
    return std::unexpected(Fail(
        cc::ApplyError::PartialApply,
        std::format("configuration written but NOT live: {}; and putting "
                    "the previous configuration back did not complete "
                    "either: {}",
                    failure.message, back.error().message)));
  }
  return std::unexpected(Fail(
      cc::ApplyError::HardwareRejected,
      std::format("the change was NOT applied: {}. It was taken back "
                  "whole and the configuration that was running still "
                  "is ({})",
                  failure.message, *back)));
}

auto SystemBackend::Install(const sc::SystemConfig& next,
                            const std::string& text,
                            const sc::SystemConfig* prior, bool force,
                            bool revert)
    -> std::expected<std::string, InstallFailure> {
  auto stop = [](cc::ApplyError code, std::string message, bool wrote) {
    return std::unexpected(
        InstallFailure{code, std::move(message), wrote});
  };
  auto code_of = [](sc::BackendError e) {
    return e == sc::BackendError::kToolMissing
               ? cc::ApplyError::Unavailable
               : cc::ApplyError::HardwareRejected;
  };

  // The services, as modules (f/sysconfig/service_module.h). Which of
  // them this change touches is decided here, once, and every step
  // below acts on that answer and on nothing else: an untouched
  // service's file is not rewritten, its checker is not run (a missing
  // binary refuses only a change to that service), and its unit is
  // not started, restarted or judged.
  sc::ModulePaths paths;
  paths.dnsmasq_conf = opts_.dnsmasq_conf;
  paths.dnsmasq_path = opts_.dnsmasq_path;
  paths.chrony_conf = opts_.chrony_conf;
  paths.chronyd_path = opts_.chronyd_path;
  paths.rsyslog_conf = opts_.rsyslog_conf;
  paths.rsyslogd_path = opts_.rsyslogd_path;
  auto modules = sc::StandardModules(paths);
  {
    sc::SshdOptions ssh_opts;
    ssh_opts.conf_path = opts_.sshd_conf;
    ssh_opts.authorized_dir = opts_.ssh_authorized_dir;
    ssh_opts.check = opts_.sshd_check;
    modules.push_back(sc::SshModule(ssh_opts, opts_.ssh_any_key));
  }
  // `force` is the repair: every service is checked, its file written
  // again and its unit brought to what the document says. A revert
  // overwrites drift but touches only what the failed change touched.
  const auto changes =
      sc::PlanModuleChanges(modules, prior, next, force && !revert);

  // Every touched service's own checker, before ANYTHING is written: a
  // service that refuses its new configuration refuses the change with
  // nothing on disk different. A revert puts back files that passed
  // these checks when they were applied, and is not refused by them.
  std::vector<std::string> notes;
  if (!revert) {
    auto checked =
        sc::CheckModuleChanges(modules, changes, force, &notes);
    if (!checked) {
      return stop(code_of(checked.error().code), checked.error().message,
                  false);
    }
  }

  // Derived network artifacts. networkd refuses before it writes; from
  // the sysctl drop-in on, a failure has written something and the
  // caller puts the prior document back.
  sc::NetworkdOptions net_opts;
  net_opts.dir = opts_.networkd_dir;
  net_opts.refuse_on_drift = !force && !revert;
  auto net = sc::ApplyNetworkd(next, net_opts);
  if (!net) {
    return stop(cc::ApplyError::HardwareRejected, net.error(), revert);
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
  sysctl_opts.refuse_on_drift = !force && !revert;
  auto sysctl = sc::ApplySysctl(next, sysctl_opts);
  if (!sysctl) {
    return stop(cc::ApplyError::HardwareRejected, sysctl.error(), true);
  }

  auto rewritten = sc::WriteModuleChanges(modules, changes);
  if (!rewritten) {
    return stop(code_of(rewritten.error().code),
                rewritten.error().message, true);
  }
  auto was_rewritten = [&](const char* unit) {
    return std::ranges::find(*rewritten, unit) != rewritten->end();
  };

  Activation activation;
  // networkd units only. The forwarding drop-in used to be appended
  // here, so a change to it alone ran `networkctl reload` -- which
  // does not read sysctl.d, and on a host whose every port is
  // externally addressed is a reload of somebody else's network that
  // nothing asked for.
  activation.networkd_changed = net->changed;
  activation.model = &next;
  activation.touched = sc::TouchedUnits(changes);
  activation.best_effort = revert;
  activation.ssh_sync = opts_.ssh_sync;
  activation.dnsmasq_changed = was_rewritten("f-dnsmasq.service");
  activation.chrony_changed = was_rewritten("f-chrony.service");
  activation.rsyslog_changed = was_rewritten("rsyslog.service");
  std::string dnsmasq_note = "no service is bound to a zone";
  for (const auto& c : changes) {
    if (c.unit == "f-dnsmasq.service" && c.next.wanted) {
      dnsmasq_note = activation.dnsmasq_changed
                         ? "dnsmasq config rewritten"
                         : "dnsmasq config unchanged";
    }
    if (c.unit == "f-chrony.service") activation.uses_time = c.next.wanted;
    if (c.unit == "rsyslog.service") {
      activation.rsyslog_wanted = c.next.wanted;
    }
    if (c.unit == sc::kSshUnit) {
      activation.ssh_managed = c.next.has_artifact;
      activation.ssh_enabled = c.next.wanted;
      activation.ssh_changed = was_rewritten(sc::kSshUnit);
    }
  }

  // Identity is applied the same way everything else is: the model
  // says what it should be, the activator makes it so, and a config
  // written with nothing acting on it is the failure this apply path
  // already had once with chrony.
  // With `addressing: external` the validator has already refused a
  // hostname or timezone (SC083); this is the same promise kept at the
  // one place that runs the commands.
  const bool owns_identity = next.addressing != sc::Addressing::kExternal;
  if (owns_identity && !next.hostname.empty()) {
    char current[256] = {};
    if (::gethostname(current, sizeof(current) - 1) != 0 ||
        next.hostname != current) {
      activation.hostname = next.hostname;
    }
  }
  if (owns_identity && !next.timezone.empty()) {
    std::error_code tz_ec;
    const auto link =
        std::filesystem::read_symlink("/etc/localtime", tz_ec);
    const std::string want = "/usr/share/zoneinfo/" + next.timezone;
    if (tz_ec || link.string() != want) {
      activation.timezone = next.timezone;
    }
  }

  // f-metrics' settings: written always, so that turning metrics off
  // is read by a unit that is still starting, and a port change
  // restarts it. Its own island: a change that leaves metrics.conf as
  // it was does not act on f-metrics.
  {
    const auto path =
        !opts_.metrics_conf.empty()
            ? opts_.metrics_conf
            : (std::filesystem::path(opts_.dnsmasq_conf).parent_path() /
               "metrics.conf")
                  .string();
    auto mc = sc::ApplyMetricsConf(next, path);
    if (!mc) {
      return stop(cc::ApplyError::HardwareRejected, mc.error().message,
                  true);
    }
    activation.metrics_changed = mc->changed;
  }

  // f-events' settings, beside them: which streams it writes.
  {
    const auto path =
        (std::filesystem::path(opts_.dnsmasq_conf).parent_path() /
         "events.conf")
            .string();
    auto ev = sc::InstallArtifact(path, sc::PlanEventsConf(next));
    if (!ev) {
      return stop(cc::ApplyError::HardwareRejected, ev.error(), true);
    }
    activation.events_changed = *ev;
  }
  // The change is about them exactly when their file changed.
  if (activation.touched) {
    if (activation.metrics_changed) {
      activation.touched->push_back("f-metrics.service");
    }
    if (activation.events_changed) {
      activation.touched->push_back("f-events.service");
    }
  }

  // journald's caps, from logging.retention.
  if (!opts_.journald_conf.empty()) {
    auto jd = sc::InstallArtifact(
        opts_.journald_conf,
        sc::PlanJournald(sc::ResolveRetention(next.retention)));
    if (!jd) {
      return stop(cc::ApplyError::HardwareRejected, jd.error(), true);
    }
    activation.journald_changed = *jd;
  }

  // The configuration itself becomes the running one only once
  // everything derived from it is on disk.
  auto installed = sc::InstallArtifact(opts_.config_path, text);
  if (!installed) {
    return stop(cc::ApplyError::PartialApply,
                std::format("artifacts written but {} not updated: {}",
                            opts_.config_path, installed.error()),
                true);
  }

  // On to off. The document agrees with the switches, so what is left
  // to stop is a unit every one of whose features is off. Stopped
  // here, before the reconcile, so that the line says why: "the model
  // no longer binds it" would be true and would not be the reason.
  const auto features = sc::LoadFeatures(opts_.features);
  const auto gated =
      sc::EnforceUnitGates(&next, features, opts_.unit_ops);

  auto activated = opts_.activate(activation);
  std::string said;
  if (!activated) {
    if (!revert) {
      return stop(cc::ApplyError::PartialApply, activated.error(), true);
    }
    // The way back reports what it could not put back; it has nowhere
    // further to go.
    said = "putting it back left this unresolved: " + activated.error();
  } else {
    said = *activated;
  }

  const auto digest = sc::BodyDigest(text);
  std::string report = std::format(
      "revision {}: {} networkd unit(s) written, {}; {}", digest,
      net->changed.size(), dnsmasq_note, said);
  for (const auto& line : notes) report += "; " + line;
  for (const auto& line : sc::UntouchedDrift(changes)) {
    report += "; " + line;
  }
  for (const auto& line : gated) report += "; " + line;
  if (!features.source.empty()) {
    report += "; features: " + features.Summary();
  }
  const auto ownership = sc::DescribeAddressing(next);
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
  // What is live now, for the next change to be measured against.
  (void)sc::InstallArtifact(AppliedMarker(), digest);
  if (!revert) {
    std::lock_guard<std::mutex> lock(mu_);
    last_report_ = report;
  }
  return report;
}

auto SystemBackend::AppliedMarker() const -> std::string {
  return (std::filesystem::path(opts_.snapshot_dir) / "applied").string();
}

auto SystemBackend::AppliedText() const
    -> std::expected<std::string, std::string> {
  if (auto digest = ReadWholeFile(AppliedMarker()); digest) {
    std::string d = *digest;
    while (!d.empty() && (d.back() == '\n' || d.back() == '\r')) {
      d.pop_back();
    }
    auto text = LoadSnapshot(d);
    if (text) return text;
  }
  // Never applied by this daemon: the configuration it found on the
  // box (the baseline), and failing that the file.
  if (!baseline_digest_.empty()) {
    auto text = LoadSnapshot(baseline_digest_);
    if (text) return text;
  }
  return ReadWholeFile(opts_.config_path);
}

}  // namespace f::confd
