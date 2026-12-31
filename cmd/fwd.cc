/// @file fwd.cc
/// @brief BPF engine daemon. No HTTP.

#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <print>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <CLI/CLI.hpp>
#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include "f/bundle_guard.h"
#include "f/bundle_verify.h"
#include "f/config.h"
#include "f/engine.h"
#include "f/ipv6_forwarding.h"
#include "f/l7_host.h"
#include "f/libbpf_log.h"
#include "f/paths.h"
#include "f/route_mgr.h"
#include "f/xdp_ownership.h"

namespace {

std::atomic<bool> g_interrupted{false};

void SignalHandler(int) {
  g_interrupted.store(true, std::memory_order_release);
}

/// The fault point `--testing-die-at` names, for the system tests that
/// stop an fwd in the middle of f-l7's handoff (f/l7_host.h's
/// `L7FaultHook`): reached, fwd is killed (`kill`, as a crash) or
/// stops as on SIGTERM (`exit`), saying nothing more to f-l7. None
/// when `point` is empty.
auto TestingFault(const std::string& point, const std::string& how)
    -> f::L7FaultHook {
  if (point.empty()) {
    return nullptr;
  }
  return [point, how](std::string_view at) {
    if (at != point) {
      return false;
    }
    spdlog::warn("testing: fwd {} at f-l7's fault point {}",
                 how == "kill" ? "killed" : "exiting", at);
    spdlog::default_logger()->flush();
    if (how == "kill") {
      ::raise(SIGKILL);
    }
    g_interrupted.store(true, std::memory_order_release);
    return true;
  };
}

auto RunEngine(const std::string& sock_addr,
               const std::string& pin_path,
               const std::string& bundle_dir,
               const f::DaemonConfig& cfg,
               const std::string& config_path,
               const std::string& log_level,
               const std::string& change_rules,
               f::L7FaultHook fault) -> int {
  f::Engine engine;
  engine.l7.SetFaultHook(std::move(fault));
  engine.change_rules_path = change_rules;
  // Where a runtime log level goes to survive a restart, and what is
  // running now so `show status` reports the level rather than a
  // belief about it.
  engine.config_path = config_path;
  engine.log_level = log_level;
  // Which table each table pin held, so a restart onto an edited
  // policy never runs one table's entries under another's name.
  engine.table_pins_path = f::kTablePinsPath;
  // IV-A4: where the endpoints attached at runtime are recorded, so a
  // restart after a crash adopts them, and how their tc hooks attach.
  engine.endpoints.record_path = f::kEndpointsPath;
  if (auto pref = f::ParseTcModePreference(cfg.endpoints_tc); pref) {
    engine.endpoints.preference = *pref;
  }
  engine.endpoints.accel_on_veth = cfg.endpoints_xdp_on_veth;
  // Socket-level Services: the cgroup a bundle's socket programs go on.
  engine.sockets.cgroup_path = cfg.sockets_cgroup;
  // What a clean stop leaves (fd.yaml `on_stop`), and the two markers
  // that tell a start a datapath was kept and a stop that f is being
  // uninstalled. Before EngineInit, which reads the first.
  engine.keep_datapath_on_stop = cfg.on_stop_keep;
  engine.kept_marker_path = f::kDatapathKeptPath;
  engine.uninstall_marker_path = f::kUninstallMarkerPath;
  // IPv6 forwarding is lowered and given back with ip_forward, and what
  // it was kept across a restart (f/ipv6_forwarding.h).
  engine.route.ipv6.conf = f::MakeProcIpv6Conf("/proc/sys");
  engine.route.ipv6.saved_path = f::kIpv6ForwardingSavedPath;
  if (cfg.on_stop_keep) {
    spdlog::info("on_stop: keep -- a clean stop leaves the datapath "
                 "attached for the next start to adopt");
  }
  // Set before EngineInit, because EngineInit is where the guard runs
  // and the guard runs before anything opens the bundle.
  engine.guard.max_attempts = cfg.bundle_max_attempts;
  engine.guard.policy = cfg.bundle_policy;
  // Before EngineInit, which is where conntrack is enabled and logs
  // the timeout it is using. Set after, the log line would report
  // the default and the sweep would run at the configured value.
  // Before EngineInit, which binds and secures the control socket.
  engine.control_group = cfg.control_group;
  // Before EngineInit, which starts the handoff before the bundle
  // loads: a bundle with Layer 7 rules loads only beside f-l7.
  engine.l7_settings.enabled = cfg.l7_enabled;
  engine.l7_settings.mark = cfg.l7_mark;
  engine.l7_settings.socket = cfg.l7_socket;
  engine.l7_settings.group = cfg.l7_group;
  engine.l7_settings.link = cfg.l7_link;
  engine.l7_settings.link_mark = cfg.l7_link_mark;
  engine.l7_settings.term.terminate_mark = cfg.l7_terminate_mark;
  engine.l7_settings.term.table = cfg.l7_terminate_table;
  engine.l7_settings.term.rule_priority = cfg.l7_terminate_rule_priority;
  engine.l7_settings.term.workers = cfg.l7_terminate_workers;
  engine.l7_settings.pin_root = pin_path;
  engine.conntrack.timeouts = cfg.conntrack_timeouts;
  engine.conntrack.gc_interval_s = cfg.conntrack_gc_interval_s;
  auto res = f::EngineInit(
      engine, sock_addr, pin_path, bundle_dir);
  if (!res) {
    spdlog::error("Init failed: {}",
                  res.error().message);
    return 1;
  }

  // Configure the reload pipeline (kReloadProg → ReloadFromSource).
  // This is unconditional, and separate from `watch.enabled`: the
  // control command is how the CLI's `commit` makes a policy live, and
  // it needs the source path and a place to put the bundle whether or
  // not anything is polling the file. Configured only by the watcher
  // thread, an operator with `watch.enabled: false` got "watcher not
  // configured" back from a commit that had nothing to do with the
  // watcher. The compiled-bundle root defaults to bundle_dir so an
  // on-demand reload updates the same `current` symlink the cold-boot
  // path reads.
  std::string compiled_dir =
      cfg.watch_compiled_dir.empty() ? bundle_dir
                                    : cfg.watch_compiled_dir;
  engine.watcher.source_path = cfg.watch_source;
  engine.watcher.compiled_dir = compiled_dir;
  if (!cfg.watch_fwl.empty()) {
    engine.watcher.fwl_path = cfg.watch_fwl;
  }

  // A bundle compiled by another fwl is compiled again once the
  // datapath is up (f/recompile.h), unless an update waiting to be
  // confirmed holds it: f-update's state says so.
  engine.update_state_path = std::string(f::kUpdateStatePath);

  // The polling thread on top of it: recompile and reload when the
  // source file's contents change.
  if (cfg.watch_enabled) {
    auto wres = f::WatcherInit(
        engine.watcher, cfg.watch_source, compiled_dir,
        cfg.watch_interval);
    if (!wres) {
      spdlog::warn("Watcher disabled: {}",
                   wres.error().message);
    } else {
      engine.watcher.fwl_path = cfg.watch_fwl;
      f::WatcherStart(engine.watcher);
      spdlog::info(
          "Watching {} every {}s (compile via {}).",
          cfg.watch_source, cfg.watch_interval.count(),
          cfg.watch_fwl);
    }
  }

  struct sigaction sa{};
  sa.sa_handler = SignalHandler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;
  sigaction(SIGINT, &sa, nullptr);
  sigaction(SIGTERM, &sa, nullptr);

  std::stop_source ss;
  std::jthread stop_checker([&ss]() {
    while (!g_interrupted.load(
               std::memory_order_acquire)) {
      std::this_thread::sleep_for(
          std::chrono::milliseconds(100));
    }
    ss.request_stop();
  });

  auto run_res = f::EngineRun(engine, ss.get_token());
  f::EngineStop(engine);
  return run_res ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
  spdlog::set_level(spdlog::level::info);
  spdlog::set_pattern(
      "[%H:%M:%S %z] [%^%L%$] %v");
  // libbpf's lines through spdlog, with a level: on its own it wrote
  // to stderr, including a kernel "Exclusivity flag on" on every
  // reload that then succeeded.
  f::InstallLibbpfLogger();

  CLI::App app{"fwd: the f firewall daemon, run as fd.service"};
  app.require_subcommand(1);
  app.fallthrough();

  std::string config_file;
  // Seeded from the config struct's defaults rather than restated
  // here. A key absent from fd.yaml must leave the value alone, and
  // it only does that if "the default" is one thing.
  const f::DaemonConfig defaults;
  std::string socket_addr = defaults.socket_addr;
  std::string pin_path = defaults.pin_path;
  // Empty until resolved below: a directory nobody named falls back
  // to the pre-0.2 location for one release (f/paths.h).
  std::string bundle_dir;
  std::string log_level = defaults.log_level;

  auto* opt_config = app.add_option("-c,--config", config_file,
                                    "YAML config file");
  auto* opt_socket = app.add_option("-s,--socket", socket_addr,
                                    "ZMQ IPC control address");
  auto* opt_pin = app.add_option("--pin-path", pin_path,
                                 "BPF map pin directory");
  app.add_option("--bundle-dir", bundle_dir,
                 std::format("Compiled-bundle root (default {}); "
                             "<dir>/current must hold a compiled "
                             "bundle or fwd refuses to start",
                             f::kBundleDir));
  // F_LOG_LEVEL: f-cni-config's `log-level` on Kubernetes, which sets
  // the agent's level too. Empty is unset, and the config file's holds.
  std::string change_rules = f::sysconfig::kChangeRulesPath;
  app.add_option("--change-rules", change_rules,
                 "The box's change rules: read for every apply, "
                 "written by `set change-rule`");
  auto* opt_log = app.add_option("-l,--log-level", log_level,
                                 "Log level")
                      ->envname("F_LOG_LEVEL")
                      ->check(CLI::IsMember({"trace", "debug",
                                             "info", "warn",
                                             "error"}));
  (void)opt_config;
  // For the system tests alone (tests/system/test_l7_gateway.py's
  // proxyrestart): an fwd that dies in the middle of f-l7's handoff.
  std::string testing_die_at;
  std::string testing_die_by = "kill";
  std::vector<std::string> points(f::kL7FaultPoints.begin(),
                                  f::kL7FaultPoints.end());
  app.add_option("--testing-die-at", testing_die_at,
                 "TESTING ONLY: die at this point of f-l7's handoff")
      ->check(CLI::IsMember(points))
      ->group("Testing");
  app.add_option("--testing-die-by", testing_die_by,
                 "TESTING ONLY: how --testing-die-at dies: kill (a "
                 "crash) or exit (as on SIGTERM)")
      ->check(CLI::IsMember({"kill", "exit"}))
      ->group("Testing");

  std::string verify_dir;
  auto* verify = app.add_subcommand(
      "verify-bundle",
      "Ask the kernel whether it will take a bundle, without "
      "attaching it or moving `current`. This is the safe order of "
      "operations: a bundle that is refused here costs a log line "
      "instead of a box that cannot boot.");
  verify->add_option("dir", verify_dir,
                     "Bundle directory (default <bundle-dir>/current)")
      ->required(false);

  app.add_subcommand("run", "Run in foreground");
  app.add_subcommand("start", "Daemonize and run");
  app.add_subcommand(
      "close-forwarding",
      "Set net.ipv4.ip_forward=0 and exit. Run by fd.service's "
      "ExecStopPost so that a SIGKILLed or crashed daemon still "
      "leaves the box non-routing.");
  app.add_subcommand(
      "reclaim-xdp",
      "Record an XDP program a previous fd left on a zone port without "
      "its record, so that the start adopts it instead of refusing the "
      "port. Run by fd.service's ExecStartPre with full privileges; it "
      "never detaches or replaces anything.");

  CLI11_PARSE(app, argc, argv);

  // Load config file. CLI flags override config values: the config
  // is read into separate variables and applied only where the
  // corresponding flag was not given. (It used to overwrite CLI
  // values unconditionally — a standalone `fwd -s ipc://... run`
  // silently bound the config file's socket instead; found by the
  // netns system tests running against a rig with /etc/f/fd.yaml.)
  f::DaemonConfig cfg;
  // The file a runtime level change writes back to. Empty when fd was
  // started without one, which the control command reports rather
  // than silently failing to persist.
  std::string resolved_config;
  {
    std::string path;
    if (!config_file.empty()) {
      path = config_file;
    } else if (std::ifstream("/etc/f/fd.yaml").good()) {
      path = "/etc/f/fd.yaml";
    }
    if (!path.empty()) {
      auto parsed = f::ParseConfigFile(path);
      if (parsed) {
        resolved_config = path;
        cfg = std::move(*parsed);
        // At error level, and never suppressed by the level this
        // same file just set. Each entry is a key the operator wrote
        // that the box is not doing; a setting believed to be in
        // force and silently defaulted is the failure this list
        // exists to prevent.
        for (const auto& p : cfg.problems) {
          spdlog::error("{}: {}", path, p);
        }
      } else {
        // Unreadable YAML. There is nothing to salvage key-by-key,
        // so every default applies -- which must be said out loud,
        // because it means none of what is in the file is running.
        spdlog::error(
            "{}: {}. NOTHING in this file is in force; running "
            "entirely on defaults.",
            path, parsed.error().message);
      }
    }
    // CLI flags override config values: the config is applied only
    // where the corresponding flag was not given. (It used to
    // overwrite CLI values unconditionally -- a standalone
    // `fwd -s ipc://... run` silently bound the config file's socket
    // instead; found by the netns system tests running against a rig
    // with /etc/f/fd.yaml.)
    if (!resolved_config.empty()) {
      if (opt_socket->count() == 0) socket_addr = cfg.socket_addr;
      if (opt_pin->count() == 0) pin_path = cfg.pin_path;
      if (opt_log->count() == 0) log_level = cfg.log_level;
    }
  }

  // One mapping, shared with the control command. Two copies would
  // eventually disagree about what a level name means.
  f::ApplyLogLevel(log_level);
  // CLI11 drops an environment value its check refuses without a word;
  // a level asked for and not in force is said.
  if (const char* env_level = std::getenv("F_LOG_LEVEL");
      env_level != nullptr && *env_level != '\0' &&
      !f::IsLogLevelName(env_level)) {
    spdlog::error(
        "F_LOG_LEVEL (f-cni-config log-level): '{}' is not a level "
        "(trace, debug, info, warn, error); using {}",
        env_level, log_level);
  }

  // After the level is applied, so the warning is not lost to it.
  {
    auto choice = f::ChooseBundleDir(bundle_dir);
    bundle_dir = choice.dir;
    if (!choice.warning.empty()) spdlog::warn("{}", choice.warning);
  }

  auto* sub = app.get_subcommands().front();

  // Before the already-running check, on purpose. This runs as
  // fd.service's ExecStopPost, and the daemon it is cleaning up after
  // may have been SIGKILLed with its pid file still on disk. Refusing
  // to close the box because a stale pid file looks like a running
  // engine is the failure this subcommand exists to prevent.
  if (sub->get_name() == "close-forwarding") {
    // With `on_stop: keep` the datapath a stopped fd leaves is still
    // filtering, which is the point of the setting; closing the box
    // under it would be the outage it exists to avoid. The marker is
    // written only by a stop that kept it, never by an uninstall.
    std::error_code ec;
    if (cfg.on_stop_keep &&
        std::filesystem::exists(f::kDatapathKeptPath, ec)) {
      spdlog::info(
          "forwarding: left as it is (on_stop: keep, and the stopped "
          "fd's datapath is still attached and filtering).");
      return 0;
    }
    f::RouteMgr route;
    auto wrote = route.WriteForwarding(false);
    if (!wrote) {
      spdlog::critical(
          "forwarding: could not lower net.ipv4.ip_forward ({}). This "
          "box may be FORWARDING WITHOUT FILTERING — no f program is "
          "guaranteed to be attached. Set it by hand: sysctl -w "
          "net.ipv4.ip_forward=0",
          wrote.error());
      return 1;
    }
    spdlog::info(
        "forwarding: net.ipv4.ip_forward = 0 (fd is not running, so "
        "nothing on this box is filtering).");
    return 0;
  }

  // Also before the already-running check: verifying a bundle is a
  // read-only question about the kernel, and the daemon being up is
  // the normal case in which an operator wants to ask it.
  if (sub->get_name() == "verify-bundle") {
    std::string dir = verify_dir.empty()
        ? bundle_dir + "/current"
        : verify_dir;
    auto scratch =
        std::format("/sys/fs/bpf/f-verify-{}", static_cast<int>(getpid()));
    auto report = f::VerifyBundle(dir, scratch);
    if (!report) {
      std::println(stderr, "error: {}", report.error());
      return 1;
    }
    for (const auto& p : report->programs) {
      if (p.loaded) {
        std::println("  zone {:<12} ok   {} xlated bytes, {} jited",
                     p.zone, p.xlated_bytes, p.jited_bytes);
      } else {
        std::println("  zone {:<12} FAIL {}", p.zone, p.why);
      }
    }
    std::println("{}", report->summary);
    return report->ok ? 0 : 1;
  }

  // Before fd starts, with the privileges fd does not have: reading a
  // program by its id needs CAP_SYS_ADMIN (f/xdp_ownership.h). Always
  // exits 0, as a best effort that must never hold up the start: what
  // it cannot record, the start refuses with the reason.
  if (sub->get_name() == "reclaim-xdp") {
    std::vector<std::string> dirs;
    for (const auto& v : {f::CurrentVersion(bundle_dir),
                          f::LastKnownGood(bundle_dir)}) {
      if (!v.empty()) dirs.push_back(bundle_dir + "/" + v);
    }
    const auto report = f::ReclaimLeftoverXdp(pin_path, dirs);
    for (const auto& r : report.reclaimed) {
      spdlog::warn(
          "reclaim-xdp: {} was left on the port by an fd that did not "
          "detach it; it uses fd's pinned maps and is recorded as fd's, "
          "so this start adopts it",
          r);
    }
    for (const auto& l : report.left) {
      spdlog::info("reclaim-xdp: left alone: {}", l);
    }
    return 0;
  }

  int holder = -1;
  int lock_fd = f::AcquirePidLock(f::kEnginePidPath, &holder);
  if (lock_fd < 0) {
    if (holder > 0) {
      spdlog::error("Engine already running (pid {}).", holder);
    } else {
      spdlog::error("Cannot take the instance lock {}: {}.",
                    f::kEnginePidPath, std::strerror(errno));
    }
    return 1;
  }

  if (sub->get_name() == "start") {
    if (daemon(1, 1) != 0) {
      spdlog::error("daemon() failed.");
      f::ReleasePidLock(lock_fd, f::kEnginePidPath);
      return 1;
    }
  }
  // After daemon(3) when backgrounding: the lock is inherited across
  // the fork, but the pid it records must be the child's.
  f::StampPidLock(lock_fd);
  int rc = RunEngine(socket_addr, pin_path, bundle_dir, cfg,
                     resolved_config, log_level, change_rules,
                     TestingFault(testing_die_at, testing_die_by));
  f::ReleasePidLock(lock_fd, f::kEnginePidPath);
  return rc;
}
