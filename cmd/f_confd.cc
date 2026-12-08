/// @file f_confd.cc
/// @brief `f-confd` — the appliance configuration daemon.
///
/// It exists for one reason the CLI cannot serve: a commit-confirmed
/// window has to be counted down by a process that survives the
/// session which armed it. An operator who changes an interface,
/// a zone or an address over SSH may sever their own access with that
/// very change; the revert timer is what brings the box back. A timer
/// running inside their CLI would die with the connection it was
/// meant to protect.
///
/// Everything about the config lifecycle — candidate, commit,
/// rollback, history, the confirm window and its durable recovery
/// across a restart — is the framework's confd::Runtime. This binary
/// supplies the product half: what "apply" means for the f appliance
/// (f::confd::SystemBackend) and a socket to reach it on.

#include <grp.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <CLI/CLI.hpp>
#include <spdlog/spdlog.h>

#include <ctime>

#include "einheit/cli/audit.h"
#include "einheit/cli/confd/health.h"
#include "einheit/cli/confd/runtime.h"
#include "einheit/cli/confd/zmq_server.h"
#include "einheit/cli/signals.h"
#include "f/confd/backup_verb.h"
#include "f/confd/console_setup.h"
#include "f/confd/history_verb.h"
#include "f/confd/ssh_verbs.h"
#include "f/confd/system_backend.h"
#include "f/confd/system_verbs.h"
#include "f/confd/service_verb.h"
#include "f/confd/update_verb.h"
#include "f/ssh/files.h"
#include "f/ssh/keystore.h"
#include "f/sysconfig/artifact.h"
#include "f/sysconfig/change_rules.h"
#include "f/sysconfig/features.h"
#include "f/control_socket.h"
#include "f/health_probes.h"

namespace {

std::mutex g_mu;
std::condition_variable g_cv;
std::atomic<bool> g_stop{false};

auto RequestStop() -> void {
  g_stop.store(true);
  g_cv.notify_all();
}

}  // namespace

auto main(int argc, char** argv) -> int {
  CLI::App app{"f-confd — appliance configuration daemon"};

  f::confd::SystemBackendOptions opts;
  std::string state_dir = "/var/lib/f/confd";
  std::string control = "ipc:///run/f/confd.sock";
  std::string events = "ipc:///run/f/confd.pub";
  std::string fd_socket = "ipc:///run/f/fd.sock";
  std::string control_group;
  std::string fd_config = "/etc/f/fd.yaml";
  std::string change_rules = f::sysconfig::kChangeRulesPath;
  f::confd::ConsolePaths console;
  std::string console_group = "www-data";
  bool no_console = false;
  bool no_activate = false;
  std::string update_tool = "/usr/bin/f-update";
  std::string backup_tool = "/usr/bin/f-backup";
  std::string history_tool = "/usr/bin/f-history";
  std::string history_notes = f::confd::kHistoryNotes;
  f::confd::SshVerbDeps ssh_deps;
  std::string sshd_path = "/usr/sbin/sshd";
  std::string ssh_sync_cmd = "systemctl start f-ssh-sync.service";
  double health_timeout_s = 60.0;
  double health_interval_s = 5.0;

  app.add_option("-c,--config", opts.config_path,
                 "System configuration file");
  app.add_option("--state-dir", state_dir,
                 "Durable confd state (history, pending confirm)");
  auto* snapshot_opt = app.add_option(
      "--snapshot-dir", opts.snapshot_dir,
      "Where applied configurations are kept (defaults to "
      "<state-dir>/snapshots)");
  app.add_option("--control", control, "Control (REP) endpoint");
  app.add_option("--events", events, "Event (PUB) endpoint");
  auto* group_opt = app.add_option(
      "--control-group", control_group,
      "Unix group allowed to open the control and event sockets "
      "(\"\" for owner only). Default: control_group in --fd-config, "
      "else f-control where the box has that group");
  app.add_option("--fd-config", fd_config,
                 "fd's configuration, read for its control_group so "
                 "that one key decides who reaches both daemons");
  app.add_option("--dnsmasq-conf", opts.dnsmasq_conf,
                 "Where the generated dnsmasq config is installed");
  app.add_option("--networkd-dir", opts.networkd_dir,
                 "Where generated networkd units are installed");
  app.add_option("--sysctl-dir", opts.sysctl_dir,
                 "Where the generated sysctl drop-in is installed");
  app.add_option("--features", opts.features.etc,
                 "This box's feature switches");
  app.add_option("--packaged-features", opts.features.packaged,
                 "The feature switches the image or package ships, "
                 "read when --features does not exist");
  app.add_option("--change-rules", change_rules,
                 "The box's change rules, held against every apply");
  app.add_option("--ui-users", console.users_file,
                 "The web console's accounts");
  app.add_option("--ui-setup-code", console.code_file,
                 "Where the console's one-time setup code is kept "
                 "(defaults to <state-dir>/ui-setup-code)");
  app.add_option("--ui-tls-dir", console.tls_dir,
                 "Where the console's certificate and key are kept");
  app.add_option("--ui-group", console_group,
                 "The group that may read the console's key and "
                 "accounts: the one its unit runs as");
  app.add_flag("--no-console-setup", no_console,
               "Make no certificate and no setup code for the web "
               "console, and offer neither verb");
  app.add_option("--update-tool", update_tool,
                 "The updater f-confd runs for `update ...` (the box's "
                 "own update; f/confd/update_verb.h)");
  app.add_option("--backup-tool", backup_tool,
                 "The tool f-confd runs for `backup ...` (the box's "
                 "stored backups; f/confd/backup_verb.h)");
  app.add_option("--history-tool", history_tool,
                 "The tool f-confd runs for `history ...` (the "
                 "configuration's history; f/confd/history_verb.h)");
  app.add_option("--history-notes", history_notes,
                 "Where a system commit's author and comment are noted "
                 "for f-history");
  app.add_option("--ssh-keys", ssh_deps.store_path,
                 "The SSH key store (f/ssh/keystore.h)");
  app.add_option("--sshd-conf", opts.sshd_conf,
                 "Where sshd's generated drop-in is installed");
  app.add_option("--ssh-authorized-dir", opts.ssh_authorized_dir,
                 "Where the generated authorized_keys files are");
  app.add_option("--sshd", sshd_path,
                 "sshd, for `sshd -t` on the drop-in");
  app.add_option("--ssh-sync", ssh_sync_cmd,
                 "How the account sync is run and waited for "
                 "(f-ssh-sync.service), split on spaces");
  app.add_option("--ssh-sync-report", ssh_deps.sync_report,
                 "The account sync's report");
  app.add_option("--root-authorized-keys", ssh_deps.root_authorized,
                 "root's own authorized_keys, counted as a way in");
  app.add_flag("--force", opts.force,
               "Overwrite artifacts that were edited by hand");
  app.add_flag("--no-activate", no_activate,
               "Write artifacts but do not reload any service");
  app.add_option("--fd-socket", fd_socket,
                 "fd's control socket, for the `counter` health check");
  app.add_option("--health-timeout", health_timeout_s,
                 "Hard timeout for one health-check evaluation "
                 "(seconds)");
  app.add_option("--health-interval", health_interval_s,
                 "Gap between evaluations of a repeatable health check "
                 "(seconds)");

  CLI11_PARSE(app, argc, argv);

  spdlog::set_pattern("[%H:%M:%S %z] [%^%L%$] %v");

  // The snapshots ARE the way back. A revert re-applies the stored
  // text of the revision it is going to, so a `--state-dir` that moved
  // the history without moving the snapshots leaves every window with
  // a deadline and nothing to restore — the auto-revert fails with
  // "no stored configuration for revision <digest>" and only the audit
  // log ever says so.
  //
  // The default was a literal `/var/lib/f/confd/snapshots`, which is
  // never empty, so the old `if (empty)` below could not fire and
  // `--state-dir` silently did not carry them. It agrees with the
  // shipped unit by coincidence and disagrees with every other tree.
  // Derived from `--state-dir` unless the operator named one.
  if (snapshot_opt->count() == 0) {
    opts.snapshot_dir = state_dir + "/snapshots";
  }
  if (no_activate) {
    opts.activate = f::confd::NullActivator();
  } else {
    // What stops a unit whose feature is off. Not with --no-activate:
    // that flag's promise is that no service is touched.
    opts.unit_ops = f::sysconfig::RealSystemdOps(opts.systemctl_path);
  }

  std::error_code ec;
  std::filesystem::create_directories(state_dir, ec);

  einheit::cli::signals::IgnoreSigpipe();
  einheit::cli::signals::ControlHandlers handlers;
  handlers.on_shutdown = [] { RequestStop(); };
  handlers.on_dump_status = [] {
    spdlog::info("f-confd: running");
  };
  einheit::cli::signals::ControlListener listener(
      std::move(handlers));

  // SSH (f/sysconfig/ssh.h, f/confd/ssh_verbs.h). The key store is
  // this daemon's to write; the accounts are f-ssh-sync's, run and
  // waited for.
  ssh_deps.users_file = console.users_file;
  ssh_deps.system_config = opts.config_path;
  ssh_deps.features = opts.features;
  ssh_deps.password_accounts = [] {
    return f::ssh::CountPasswordAccounts();
  };
  ssh_deps.log = [](const std::string& line) {
    spdlog::info("f-confd ssh: {}", line);
  };
  ssh_deps.sync = [ssh_sync_cmd, no_activate,
                   report = ssh_deps.sync_report]()
      -> std::optional<std::string> {
    if (no_activate) return std::nullopt;
    std::vector<std::string> argv;
    std::istringstream words(ssh_sync_cmd);
    for (std::string w; words >> w;) argv.push_back(w);
    if (argv.empty()) return std::nullopt;
    const auto [rc, out] = f::ssh::RunCommand(argv);
    if (rc == 0) return std::nullopt;
    std::string why = out;
    const auto j = nlohmann::json::parse(f::ssh::ReadText(report), nullptr,
                                         false);
    if (j.is_object()) {
      for (const auto& e : j.value("errors", nlohmann::json::array())) {
        why += (why.empty() ? "" : "; ") + e.get<std::string>();
      }
    }
    return std::format("f-ssh-sync failed ({}): {}", rc, why);
  };
  auto access_now = [ssh_deps] {
    auto store = f::ssh::LoadKeyStore(ssh_deps.store_path);
    return f::confd::AccessOf(
        store ? *store : f::ssh::KeyStore{},
        f::ssh::LoadConsoleUsers(ssh_deps.users_file),
        f::confd::CountKeyLines(ssh_deps.root_authorized),
        ssh_deps.password_accounts());
  };
  opts.ssh_any_key = [access_now] {
    const auto a = access_now();
    return a.account_keys + a.root_keys > 0;
  };
  opts.ssh_lockout = [access_now](const f::sysconfig::SshService& ssh) {
    return f::sysconfig::SshLockout(ssh, access_now());
  };
  opts.sshd_check = [sshd_path]() -> std::pair<int, std::string> {
    if (::access(sshd_path.c_str(), X_OK) != 0) {
      return {127, sshd_path + " is not installed"};
    }
    // `sshd -t` wants its privilege separation directory, which exists
    // only while ssh.service runs, and this daemon may not make it: with
    // sshd stopped (SSH was off) the check runs in a unit of its own that
    // has the directory.
    if (::access("/run/sshd", F_OK) != 0) {
      return f::ssh::RunCommand({"systemd-run", "--wait", "--pipe",
                                 "--quiet", "--collect", "-p",
                                 "RuntimeDirectory=sshd", sshd_path, "-t"});
    }
    return f::ssh::RunCommand({sshd_path, "-t"});
  };
  opts.ssh_sync = ssh_deps.sync;
  f::confd::SshVerbs ssh_verbs(ssh_deps);

  f::confd::SystemBackend backend(opts);

  // The feature switches, held against the box as it is now. This is
  // where a switch thrown while f-confd was down takes effect: a unit
  // that may no longer run is stopped here, not at some later apply.
  // Nothing in it can stop f-confd from starting; this process holds
  // the revert timer.
  {
    const auto report = backend.EnforceFeatures();
    if (report.features.Ok()) {
      spdlog::info("f-confd features: {}", report.features.Summary());
    }
    for (const auto& d : report.conflicts) {
      spdlog::error("f-confd features: {}", d.Format());
    }
    if (!report.conflicts.empty()) {
      spdlog::error(
          "f-confd features: every `apply system` is refused until "
          "{} and the features document agree; the box keeps the "
          "network configuration it has",
          opts.config_path);
    }
    for (const auto& line : report.units) {
      spdlog::warn("f-confd features: {}", line);
    }
  }

  einheit::cli::confd::RuntimeOptions rt_opts;
  rt_opts.state_dir = state_dir;
  rt_opts.audit = [](const einheit::cli::audit::Record& rec) {
    spdlog::info("audit user={} cmd={} ok={} outcome={}", rec.user,
                 rec.wire_command, rec.ok, rec.outcome);
  };
  // The health surface behind `apply system auto`. Registered here
  // rather than in the framework because what is worth watching is a
  // product fact — and it runs HERE, in the process that owns the
  // revert timer, because a checker anywhere else cannot confirm a
  // commit that just severed management.
  auto health = std::make_shared<einheit::cli::confd::HealthRegistry>();
  f::RegisterHealthProbes(health.get(),
                          f::DefaultHealthProbeDeps(fd_socket));
  rt_opts.health = health;
  rt_opts.health_timeout = std::chrono::milliseconds(
      static_cast<long long>(health_timeout_s * 1000.0));
  rt_opts.health_interval = std::chrono::milliseconds(
      static_cast<long long>(health_interval_s * 1000.0));

  // A client that may reach this socket and may not write /etc/f
  // hands the configuration over as text (f/confd/system_verbs.h):
  // the console, which runs as www-data in a read-only file system.
  rt_opts.verbs[f::confd::kStageSystemVerb] = f::confd::StageSystemVerb(
      &backend, [features = opts.features] {
        return f::sysconfig::LoadFeatures(features);
      });
  // The box's change rules, read for every apply, so an edit of the
  // file counts at once. The clients make the same judgement first;
  // this is the one that holds whoever the client is.
  auto guard = f::confd::SystemCommitGuard(
      [change_rules] { return f::sysconfig::LoadChangeRules(change_rules); },
      [path = opts.config_path]() -> std::string {
        std::ifstream in(path, std::ios::binary);
        if (!in) return {};
        const std::string text((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
        return f::sysconfig::BodyDigest(text);
      });
  // A commit the guard lets through leaves its author and comment for
  // f-history, which writes the configuration's history commit once
  // the change is confirmed (f/confd/history_verb.h).
  rt_opts.commit_guard = f::confd::HistoryNotingGuard(
      std::move(guard), history_notes,
      [] { return static_cast<std::int64_t>(std::time(nullptr)); });

  // The console's first account and its certificate
  // (f/confd/console_setup.h). Prepared before the socket exists, so
  // the console, which is ordered after this daemon, finds both.
  if (console.code_file == f::confd::ConsolePaths{}.code_file) {
    console.code_file = state_dir + "/ui-setup-code";
  }
  f::confd::ConsoleDeps console_deps;
  if (const auto* gr = ::getgrnam(console_group.c_str())) {
    console_deps.group = gr->gr_gid;
  }
  {
    char host[256] = {};
    if (::gethostname(host, sizeof(host) - 1) == 0 && host[0] != '\0') {
      console_deps.hostname = host;
    }
  }
  f::confd::ConsoleSetup console_setup(console, console_deps);
  if (!no_console) {
    for (const auto& line : console_setup.Prepare()) {
      spdlog::info("f-confd {}", line);
    }
    rt_opts.verbs[f::confd::kUiSetupVerb] = console_setup.SetupVerb();
    rt_opts.verbs[f::confd::kUiTlsInstallVerb] =
        console_setup.TlsInstallVerb();
    rt_opts.verbs[f::confd::kUiConsoleStatusVerb] =
        console_setup.StatusVerb();
  }

  // The box's own update. f-confd only runs `f-update`, which writes
  // the request down and starts f-update.service: apt never runs in
  // this process, which has no network and is restarted by the
  // package it would be installing.
  // `restart service <name>` (f/confd/service_verb.h): a service whose
  // configuration is fine, started again. Not with --no-activate.
  if (!no_activate) {
    rt_opts.verbs[f::confd::kServiceRestartVerb] =
        f::confd::ServiceRestartVerb(
            f::sysconfig::RealSystemdOps(opts.systemctl_path),
            std::chrono::milliseconds(1500));
  }
  rt_opts.verbs[f::confd::kUpdateVerb] = f::confd::UpdateVerb(
      update_tool, f::confd::RealUpdateRunner(std::chrono::seconds(60)));
  // The stored backups, root's alone: f-backup reads and writes them,
  // and a reply carries at most one backup document (1 MiB, escaped).
  // The configuration's history (f-history): read here, pushed by
  // f-history-push.service, which has the network f-confd has not.
  rt_opts.verbs[f::confd::kHistoryVerb] = f::confd::HistoryVerb(
      history_tool, f::confd::RealUpdateRunner(std::chrono::seconds(60),
                                               4 * 1024 * 1024));
  rt_opts.verbs[f::confd::kBackupVerb] = f::confd::BackupVerb(
      backup_tool, f::confd::RealUpdateRunner(std::chrono::seconds(120),
                                              4 * 1024 * 1024));

  rt_opts.verbs[f::confd::kSshKeysVerb] = ssh_verbs.KeysVerb();
  rt_opts.verbs[f::confd::kSshKeyAddVerb] = ssh_verbs.AddVerb();
  rt_opts.verbs[f::confd::kSshKeyDeleteVerb] = ssh_verbs.DeleteVerb();
  // The accounts as the files say, once at the start: a change made
  // while this daemon was down (a user removed by hand from ui-users)
  // takes effect now. Not waited for.
  std::thread([&ssh_verbs] {
    if (auto failed = ssh_verbs.Sync()) {
      spdlog::warn("f-confd ssh: {}", *failed);
    }
  }).detach();

  einheit::cli::confd::Runtime runtime(backend, rt_opts);

  einheit::cli::confd::ZmqServerConfig srv_cfg;
  srv_cfg.control_endpoint = control;
  srv_cfg.event_endpoint = events;
  // The sockets are born 0600 and then given to whoever fd.yaml says
  // may control the firewall: what `apply system` does through this
  // socket is no smaller than what `reload firewall` does through
  // fd's. They used to be left at whatever the inherited umask made
  // of 0666.
  auto server = [&] {
    const f::BindUmask narrow;
    return std::make_unique<einheit::cli::confd::ZmqServer>(runtime,
                                                            srv_cfg);
  }();
  const std::optional<std::string> wanted =
      group_opt->count() > 0 ? std::optional<std::string>(control_group)
                             : f::ReadControlGroupKey(fd_config);
  for (const auto* endpoint :
       {&server->ControlEndpoint(), &server->EventEndpoint()}) {
    const auto path = f::IpcPath(*endpoint);
    if (!path) continue;
    auto access =
        f::ResolveSocketAccess(wanted, f::SystemGroupLookup());
    if (access) {
      if (auto done = f::ApplySocketAccess(*path, &*access); !done) {
        access = std::unexpected(done.error());
      }
    }
    if (!access) {
      // Not a reason to stop: this daemon holds the revert timer, and
      // the socket is still at the 0600 it was born with. root can
      // reach it; the group cannot, and this line says why.
      spdlog::error("f-confd socket {} stays owner-only: {}", *path,
                    access.error());
      continue;
    }
    spdlog::info("f-confd socket: {} (mode {:04o}, {})", *path,
                 access->mode, access->note);
  }

  spdlog::info("f-confd listening on {} (config {}, state {})",
               server->ControlEndpoint(), opts.config_path,
               state_dir);
  auto pending = runtime.PendingConfirmState();
  if (pending.armed) {
    spdlog::warn(
        "f-confd: a commit-confirm window is still open — "
        "commit {} reverts to {} unless confirmed",
        pending.pending_commit, pending.rollback_to);
  }

  {
    std::unique_lock<std::mutex> lock(g_mu);
    g_cv.wait(lock, [] { return g_stop.load(); });
  }
  spdlog::info("f-confd stopping.");
  return 0;
}
