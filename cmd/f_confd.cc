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
#include <sys/statvfs.h>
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
#include <string>
#include <thread>

#include <CLI/CLI.hpp>
#include <spdlog/spdlog.h>

#include "einheit/cli/audit.h"
#include "einheit/cli/confd/health.h"
#include "einheit/cli/confd/runtime.h"
#include "einheit/cli/confd/zmq_server.h"
#include "einheit/cli/signals.h"
#include "f/confd/console_setup.h"
#include "f/confd/journal_verb.h"
#include "f/confd/observe_verbs.h"
#include "f/confd/system_backend.h"
#include "f/confd/system_verbs.h"
#include "f/confd/update_verb.h"
#include "f/sysconfig/artifact.h"
#include "f/sysconfig/change_rules.h"
#include "f/sysconfig/features.h"
#include "f/sysconfig/metrics.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/retention.h"
#include "f/sysconfig/storage.h"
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
  if (!no_activate) {
    opts.journald_conf = f::sysconfig::kJournaldDropInPath;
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

  // Snapshots nothing names any more, once at start (each apply prunes
  // again): the store had no bound at all before 0.17.
  {
    auto running = f::sysconfig::ParseSystemConfigFile(opts.config_path);
    const auto limits = f::sysconfig::ResolveRetention(
        running ? running->retention : f::sysconfig::LogRetention{});
    const auto pruned = f::sysconfig::PruneSnapshots(
        opts.snapshot_dir, limits.snapshots,
        f::sysconfig::DigestsNamedIn(state_dir, opts.snapshot_dir));
    if (!pruned.removed.empty()) {
      spdlog::info("f-confd: {} configuration snapshot(s) nothing names "
                   "removed, {} bytes",
                   pruned.removed.size(), pruned.reclaimed);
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
  rt_opts.commit_guard = f::confd::SystemCommitGuard(
      [change_rules] { return f::sysconfig::LoadChangeRules(change_rules); },
      [path = opts.config_path]() -> std::string {
        std::ifstream in(path, std::ios::binary);
        if (!in) return {};
        const std::string text((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
        return f::sysconfig::BodyDigest(text);
      });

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
  rt_opts.verbs[f::confd::kUpdateVerb] = f::confd::UpdateVerb(
      update_tool, f::confd::RealUpdateRunner(std::chrono::seconds(60)));

  // The journal of f's own units, for the console's Logs page: a client
  // in the control group reads it here, and is never given the
  // systemd-journal group, which reads every unit's
  // (f/confd/journal_verb.h).
  rt_opts.verbs[f::confd::kJournalVerb] = f::confd::JournalVerb(
      "/usr/bin/journalctl",
      f::confd::RealUpdateRunner(std::chrono::seconds(15)));

  // What f-metrics exports of the configuration plane, and the metrics
  // endpoint's account (f/confd/observe_verbs.h). The runtime is made
  // below, from these options, so the verb reaches it through a
  // pointer set once it exists.
  //
  // The runtime holds its lock while a verb runs, so the verb must not
  // call back into it: what it says of the history and the window is
  // a snapshot taken outside any request, every two seconds, by the
  // thread below.
  struct PlaneSnapshot {
    std::mutex mu;
    std::size_t commits = 0;
    std::optional<nlohmann::json> confirm;
  };
  auto plane = std::make_shared<PlaneSnapshot>();
  {
    f::confd::ObserveSources src;
    src.commits = [plane]() -> std::size_t {
      std::lock_guard<std::mutex> lk(plane->mu);
      return plane->commits;
    };
    src.confirm = [plane]() -> std::optional<nlohmann::json> {
      std::lock_guard<std::mutex> lk(plane->mu);
      return plane->confirm;
    };
    src.running = [path = opts.config_path]()
        -> std::optional<f::sysconfig::SystemConfig> {
      auto parsed = f::sysconfig::ParseSystemConfigFile(path);
      if (!parsed) return std::nullopt;
      return *parsed;
    };
    src.update = [update_tool,
                  run = f::confd::RealUpdateRunner(
                      std::chrono::seconds(20))]() -> nlohmann::json {
      const auto [rc, out] = run({update_tool, "--json", "status"});
      auto j = nlohmann::json::parse(out, nullptr, false);
      if (rc != 0 || !j.is_object()) return nullptr;
      // An observer reads the state, not the record of it.
      j.erase("history");
      j.erase("versions");
      return j;
    };
    src.now = [] {
      return static_cast<std::int64_t>(::time(nullptr));
    };
    src.disk = [path = opts.config_path]() -> nlohmann::json {
      auto running = f::sysconfig::ParseSystemConfigFile(path);
      const auto limits = f::sysconfig::ResolveRetention(
          running ? running->retention : f::sysconfig::LogRetention{});
      const auto use = f::sysconfig::DiskUse(limits);
      struct statvfs vfs{};
      std::uint64_t free_bytes = 0;
      if (::statvfs("/var/log", &vfs) == 0) {
        free_bytes = static_cast<std::uint64_t>(vfs.f_bavail) * vfs.f_frsize;
      }
      nlohmann::json cats = nlohmann::json::array();
      for (const auto& c : use) {
        cats.push_back({{"name", c.name}, {"path", c.path},
                        {"bytes", c.bytes}, {"limit", c.limit}});
      }
      return {{"categories", cats},
              {"free_bytes", free_bytes},
              {"keep_free_bytes",
               static_cast<std::uint64_t>(limits.keep_free_mb) << 20},
              {"tight", f::sysconfig::DiskTight(use, free_bytes, limits)},
              {"limits",
               {{"journal_mb", limits.journal_mb},
                {"journal_days", limits.journal_days},
                {"file_mb", limits.file_mb},
                {"keep", limits.keep},
                {"history_mb", limits.history_mb},
                {"snapshots", limits.snapshots}}}};
    };
    rt_opts.verbs[f::confd::kObserveVerb] =
        f::confd::ObserveVerb(std::move(src));
  }
  {
    const std::string users = f::sysconfig::kMetricsUsersPath;
    auto write = [](const std::string& path, const std::string& text) {
      // Root's alone: f-metrics is given it by systemd
      // (LoadCredential=), never by its mode.
      const f::BindUmask narrow;
      auto put = f::sysconfig::InstallArtifact(path, text);
      if (!put) return put.error();
      std::error_code ec;
      std::filesystem::permissions(path,
                                   std::filesystem::perms::owner_read |
                                       std::filesystem::perms::owner_write,
                                   ec);
      return ec ? ec.message() : std::string();
    };
    // LoadCredential= refuses to start a unit whose file is missing:
    // the file exists from the first start on, empty until an admin
    // sets a password.
    std::error_code ec;
    if (!no_activate && !std::filesystem::exists(users, ec)) {
      if (const auto err = write(users, "# no account yet\n");
          !err.empty()) {
        spdlog::warn("f-confd: {} could not be made: {}", users, err);
      }
    }
    rt_opts.verbs[f::confd::kMetricsPasswordVerb] =
        f::confd::MetricsPasswordVerb(
            users, write, [no_activate] {
              if (no_activate) return;
              f::confd::RealUpdateRunner(std::chrono::seconds(20))(
                  {"/usr/bin/systemctl", "try-restart",
                   "f-metrics.service"});
            });
  }

  // The CA of a TLS log collector (logging.remote[].ca), kept where the
  // rsyslog drop-in names it. A certificate is no secret: 0644.
  rt_opts.verbs[f::confd::kLogCaVerb] = f::confd::LogCaVerb(
      f::sysconfig::kLogCaDir,
      [](const std::string& path, const std::string& text) {
        auto put = f::sysconfig::InstallArtifact(path, text);
        return put ? std::string() : put.error();
      });

  einheit::cli::confd::Runtime runtime(backend, rt_opts);
  std::atomic<bool> stop_plane{false};
  std::thread plane_watch([&runtime, plane, &stop_plane] {
    for (int tick = 0; !stop_plane.load(); ++tick) {
      if (tick % 20 == 0) {
        const auto commits = runtime.HistorySize();
        const auto p = runtime.PendingConfirmState();
        std::optional<nlohmann::json> confirm;
        if (p.armed) {
          confirm = nlohmann::json{
              {"pending", p.pending_commit},
              {"rollback_to", p.rollback_to},
              {"deadline_s", p.deadline_epoch_ms / 1000}};
        }
        std::lock_guard<std::mutex> lk(plane->mu);
        plane->commits = commits;
        plane->confirm = std::move(confirm);
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  });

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
  stop_plane.store(true);
  if (plane_watch.joinable()) plane_watch.join();
  spdlog::info("f-confd stopping.");
  return 0;
}
