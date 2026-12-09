/// @file einheit_f_ui.cc
/// @brief f firewall appliance web UI.
///
/// It does NOT read BPF maps — this comment said it did, and that was
/// the whole defect: the pages that opened pinned maps in process
/// opened names no v0.4 bundle pins and were blank on every box ever
/// deployed. Every page here asks `fd` over the control socket, which
/// is why this binary needs no capability of any kind.

#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <thread>

#include <CLI/CLI.hpp>
#include <crow.h>
#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include "adapters/fw/console_listen.h"
#include "adapters/fw/ui_adapter.h"
#include "einheit/ui/redirect.h"
#include "f/policy/files.h"
#include "f/sysconfig/features.h"
#include "einheit/ui/app.h"
#include "einheit/ui/auth/authenticator.h"
#include "einheit/ui/auth/routes.h"
#include "einheit/ui/render/template_engine.h"
#include "einheit/ui/route.h"
#include "einheit/ui/server.h"
#include "einheit/ui/stream.h"
#include "einheit/ui/theme.h"

// The framework's TLS branch is `#ifdef CROW_ENABLE_SSL`
// (ui/src/server.cc:90). That define comes from the Crow target, and
// `f/cmake/deps.cmake` set it OFF — and won, because it is included
// long before the framework declares its own Crow with SSL ON and
// FetchContent's first declaration wins. So this binary could not
// serve TLS on any box, whatever it was passed, and nothing said so:
// the flags simply produced a confusing "both must be provided".
//
// Failing the BUILD is the guard, because every other symptom of this
// is silence.
// To fix: set CROW_ENABLE_SSL ON in cmake/deps.cmake.
#ifndef CROW_ENABLE_SSL
#error "einheit-f-ui cannot serve TLS without CROW_ENABLE_SSL"
#endif

namespace {

// The policy as the compiler reads it: the file, or a policy directory
// beside it (`/etc/f/policy`, after a split or on an appliance) when the
// file is not there. `path` may name the directory itself. Never an
// ifstream on the path: reading a directory throws.
auto PolicyTextAt(const std::string& path) -> std::string {
  std::string source = path;
  std::error_code missing;
  if (!std::filesystem::exists(source, missing)) {
    const auto dir = std::filesystem::path(source).parent_path() / "policy";
    if (std::filesystem::is_directory(dir, missing)) source = dir.string();
  }
  const auto files = f::policy::ReadPolicySource(source);
  return files ? f::policy::PolicyText(*files) : std::string();
}

}  // namespace

auto main(int argc, char** argv) -> int {
  CLI::App app{
      "einheit-f-ui — f firewall web dashboard"};
  // Loopback by default. This process serves the whole firewall state
  // (the loaded ruleset, the zone topology, the NAT table, live
  // conntrack), so reaching it from elsewhere is a deliberate act:
  //
  //   - every page needs a login (`--users-file`, created with
  //     `einheit-f set ui user`), and there is no default account, so
  //     a fresh box serves only a page saying how to make one;
  //   - plain HTTP on anything but loopback refuses to start unless
  //     `--insecure-http` says to, because a password and a session
  //     cookie would cross the network in clear. Give --tls-cert and
  //     --tls-key, or reach loopback through an SSH tunnel.
  //
  // The default was 0.0.0.0 until 2026-08-16. Combined with a shipped
  // unit that passed --bind 0.0.0.0 --port 443 and a firstboot policy
  // that admitted 443 on the UPLINK zone, a stock box published all of
  // the above to the internet with no login at all.
  std::string bind = "127.0.0.1";
  uint16_t port = 7542;
  // Empty means plaintext. The framework serves TLS when both are set
  // (`ui/src/server.cc:90`) and errors when only one is
  // (`ServerError::TlsConfigFailed`), so a half-configured box fails
  // loudly rather than quietly serving cleartext on 443.
  std::string tls_cert;
  std::string tls_key;
  bool insecure_http = false;
  // Root's file, mode 0640, group www-data: the unit's user reads it,
  // nobody else sees the hashes. Written only by `set ui user`.
  std::string users_file = "/etc/f/ui-users";
  int session_idle_min = 15;
  std::string fd_socket = "ipc:///run/f/control.sock";
  int sample_ms = 1000;
  int history_mb = 64;
  std::string templates_dir;
  std::string assets_dir;
  std::string brand_dir;
  std::string state_dir = "/var/lib/f/ui";
  std::string policy_state_dir = "/var/lib/f/policy";
  std::string fwl_path = "/usr/bin/fwl";
  std::string confd_socket = "ipc:///run/f/confd.sock";
  std::string terminal_socket = "/run/f/terminal.sock";
  std::string system_config = "/etc/f/system.yaml";
  std::string features = "/etc/f/features.yaml";
  std::string change_rules = "/etc/f/change-rules.yaml";
  std::string ssh_dir = "/etc/ssh";
  std::string theme_name = "psychotropic";
  std::string policy_file = "/etc/f/rules.fw";
  uint16_t redirect_port = 0;
  bool setup_code = false;
  std::string resolve_for;

  app.add_option("--bind", bind,
                 "Bind address, or `management`: the address of the "
                 "first zone whose policy admits this port and that no "
                 "zone leaves through (never the uplink), and loopback "
                 "when there is none or the console-lan feature is off");
  app.add_option("--resolve-bind", resolve_for,
                 "Print where `--bind management` would listen for "
                 "--port, as JSON, and exit; the value is the feature "
                 "that lets it leave loopback (console-lan, metrics). "
                 "f-metrics asks this, so one rule decides both");
  app.add_option("--policy-file", policy_file,
                 "The policy `--bind management` reads the zones from");
  app.add_option("--http-redirect-port", redirect_port,
                 "With TLS: also listen here on the same address and "
                 "send every request to HTTPS (0: do not)");
  app.add_flag("--setup-code", setup_code,
               "While no account exists, serve a form that makes the "
               "first one for whoever names the box's setup code "
               "(`einheit-f show setup-code`); f-confd checks the code "
               "and writes the account");
  app.add_option("--port", port, "TCP port");
  app.add_option("--tls-cert", tls_cert,
                 "PEM certificate chain; enables HTTPS with --tls-key");
  app.add_option("--tls-key", tls_key,
                 "PEM private key; enables HTTPS with --tls-cert");
  app.add_flag("--insecure-http", insecure_http,
               "Serve plain HTTP on a non-loopback --bind anyway; "
               "logins then cross the network in clear");
  app.add_option("--users-file", users_file,
                 "Web UI accounts (einheit-f set ui user ...)");
  app.add_option("--session-idle-minutes", session_idle_min,
                 "Log a session out after this long unused")
      ->check(CLI::Range(1, 24 * 60));
  app.add_option("--socket", fd_socket,
                 "fd control socket endpoint");
  app.add_option("--sample-ms", sample_ms,
                 "Live-view sampling interval (ms)");
  app.add_option("--history-mb", history_mb,
                 "The most the history may take on disk, in the state "
                 "directory (about half a MiB a series for a year); 0 "
                 "keeps a day of it in memory only")
      ->check(CLI::Range(0, 4096));
  app.add_option("--templates", templates_dir,
                 "Override templates root");
  app.add_option("--assets", assets_dir,
                 "Override assets directory");
  app.add_option("--brand-assets", brand_dir,
                 "Override the directory of logos served at /brand");
  app.add_option("--state-dir", state_dir,
                 "The dashboard's own state: policy candidates, the "
                 "pending change, the change log");
  app.add_option("--policy-state-dir", policy_state_dir,
                 "Where einheit-f keeps its configure lock");
  app.add_option("--fwl", fwl_path, "The FWL compiler");
  app.add_option("--terminal-socket", terminal_socket,
                 "f-terminal's socket, for the console's terminal");
  app.add_option("--confd-socket", confd_socket,
                 "f-confd's control socket: a system configuration "
                 "change is applied, counted down and reverted there");
  app.add_option("--change-rules", change_rules,
                 "The box's change rules, as fd reads them");
  app.add_option("--features", features,
                 "The box's feature switches: what is off has no page, "
                 "no form and no route in the console");
  app.add_option("--system-config", system_config,
                 "The system configuration Network, Interfaces edits");
  app.add_option("--ssh-dir", ssh_dir,
                 "Where sshd's host keys are, for Settings, SSH");
  app.add_option("--theme", theme_name,
                 "Color theme name");

  try {
    app.parse(argc, argv);
  } catch (const CLI::ParseError& e) {
    return app.exit(e);
  }

  if (!resolve_for.empty()) {
    f::sysconfig::FeaturePaths paths;
    paths.etc = features;
    const auto switches = f::sysconfig::LoadFeatures(paths);
    const auto feature = f::sysconfig::FeatureByKey(resolve_for);
    if (!feature) {
      std::cerr << std::format("--resolve-bind: no feature '{}'\n",
                               resolve_for);
      return 2;
    }
    const auto c = einheit::adapters::fw::ChooseListen(
        PolicyTextAt(policy_file), port, switches.Enabled(*feature),
        einheit::adapters::fw::KernelAddressesOf);
    std::cout << nlohmann::json{{"address", c.address},
                                {"zone", c.zone},
                                {"interface", c.interface},
                                {"why", c.why}}
                     .dump()
              << "\n";
    return 0;
  }

  // `--bind management`: where this box's own policy admits the
  // console, decided now and looked at again while it runs. When the
  // answer changes (the LAN got its address, the policy moved
  // management, the feature was switched) this process ends with a
  // failure status and its unit starts it again on the new address: a
  // server binds once.
  const bool tls = !tls_cert.empty() && !tls_key.empty();
  // f-confd makes the certificate as it starts, and this process may
  // have been started in the same second: wait for the files a short
  // while rather than fail on a box that is merely still booting.
  if (tls) {
    std::error_code ec;
    for (int i = 0; i < 100; ++i) {
      if (std::filesystem::exists(tls_cert, ec) &&
          ::access(tls_key.c_str(), R_OK) == 0) {
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
  }
  const bool by_policy = bind == "management";
  auto resolve = [&] {
    f::sysconfig::FeaturePaths paths;
    paths.etc = features;
    const auto switches = f::sysconfig::LoadFeatures(paths);
    return einheit::adapters::fw::ChooseListen(
        PolicyTextAt(policy_file), port,
        switches.Enabled(f::sysconfig::Feature::kConsoleLan),
        einheit::adapters::fw::KernelAddressesOf);
  };
  // Where the console listens, for Settings, Access to say.
  einheit::adapters::fw::ConsoleListenInfo listen_info;
  listen_info.how = by_policy ? "management" : "fixed";
  listen_info.tls = tls;
  if (by_policy) {
    const auto choice = resolve();
    bind = choice.address;
    listen_info.zone = choice.zone;
    listen_info.interface = choice.interface;
    listen_info.why = choice.why;
    spdlog::info("--bind management: {} ({})", bind, choice.why);
    if (!tls && bind != "127.0.0.1") {
      // Never plain HTTP on a network because a policy admitted it.
      spdlog::warn("no certificate was given, so the console stays on "
                   "loopback instead of {}",
                   bind);
      bind = "127.0.0.1";
      listen_info.zone.clear();
      listen_info.interface.clear();
      listen_info.why = "no certificate was given, so the console stays "
                        "on loopback";
    }
  }
  std::atomic<bool> stop_watch{false};
  std::thread watch;
  if (by_policy && tls) {
    watch = std::thread([&, bound = bind] {
      for (int tick = 0; !stop_watch.load(); ++tick) {
        std::this_thread::sleep_for(std::chrono::seconds(1));
        if (tick % 10 != 9) continue;
        const auto now = resolve();
        if (now.address == bound) continue;
        spdlog::warn("the management address is now {} ({}), not {}: "
                     "ending so that the console starts on it",
                     now.address, now.why, bound);
        std::_Exit(75);
      }
    });
  }

  einheit::adapters::fw::FwUiConfig ucfg;
  ucfg.restart = [] {
    spdlog::info("ending so that the console starts with its new "
                 "certificate");
    std::_Exit(75);
  };
  ucfg.fd_socket = fd_socket;
  ucfg.sample_interval_ms = sample_ms;
  ucfg.history_bytes = static_cast<uint64_t>(history_mb) * 1024 * 1024;
  ucfg.assets_dir = brand_dir;
  ucfg.state_dir = state_dir;
  ucfg.policy_state_dir = policy_state_dir;
  ucfg.fwl_path = fwl_path;
  ucfg.confd_socket = confd_socket;
  ucfg.terminal_socket = terminal_socket;
  ucfg.system_config = system_config;
  ucfg.features_path = features;
  ucfg.change_rules_path = change_rules;
  ucfg.ssh_dir = ssh_dir;
  ucfg.users_file = users_file;
  ucfg.session_idle_min = session_idle_min;
  listen_info.address = bind;
  listen_info.port = port;
  if (listen_info.why.empty()) {
    listen_info.why = "the address --bind names";
  }
  ucfg.listen = listen_info;
  auto adapter =
      einheit::adapters::fw::NewFwUiAdapter(
          std::move(ucfg));

  einheit::ui::render::TemplateEngineConfig tcfg;
  tcfg.search_paths.push_back(adapter->TemplatesDir());
  if (!templates_dir.empty()) {
    tcfg.search_paths.push_back(templates_dir);
  }
#ifdef EINHEIT_UI_TEMPLATES_DIR
  tcfg.search_paths.push_back(EINHEIT_UI_TEMPLATES_DIR);
#endif
  einheit::ui::render::TemplateEngine engine(
      std::move(tcfg));

  einheit::ui::App crow_app;
  einheit::ui::ServerConfig scfg;
  scfg.bind_addr = bind;
  // (`bind` is an address by now, whatever was asked for.)
  scfg.port = port;
  scfg.tls_cert_path = tls_cert;
  scfg.tls_key_path = tls_key;
  scfg.insecure_http = insecure_http;
  if (!assets_dir.empty()) {
    scfg.assets_dir = assets_dir;
  }
#ifdef EINHEIT_UI_ASSETS_DIR
  else {
    scfg.assets_dir = EINHEIT_UI_ASSETS_DIR;
  }
#endif
  if (auto r = einheit::ui::Configure(crow_app, scfg);
      !r) {
    std::cerr << std::format("server config: {}\n",
                             r.error().message);
    return 1;
  }

  // The gate goes on before a single data route exists. It is a
  // middleware on the app type, so every route mounted after this,
  // including the adapter's and the /events socket, passes it.
  einheit::ui::auth::AuthenticatorConfig acfg;
  acfg.users_path = users_file;
  acfg.session.idle_timeout = std::chrono::minutes(session_idle_min);
  einheit::ui::auth::Authenticator authn(acfg);
  einheit::ui::auth::GateConfig gcfg;
  gcfg.product = adapter->DisplayName();
  gcfg.secure_cookie = tls;
  // HSTS only with a certificate the user installed: with the box's
  // self-signed one it would turn a warning the user may pass into
  // an error they may not, on the day the certificate is replaced.
  if (tls) {
    std::ifstream origin(
        (std::filesystem::path(tls_cert).parent_path() / "console.origin"));
    std::string word;
    origin >> word;
    gcfg.hsts = word == "installed";
  }
  if (setup_code) {
    gcfg.setup = [raw = adapter.get()](
                     const einheit::ui::auth::SetupAsk& ask) {
      const auto got = einheit::adapters::fw::FwSetupFirstAccount(
          *raw, ask.code, ask.user, ask.password, ask.remote);
      return einheit::ui::auth::SetupResult{
          .ok = got.ok, .error = got.error, .wrong_code = got.wrong_code};
    };
  }
  // What the login and setup pages load, and nothing else. Neither
  // carries any firewall state.
  gcfg.public_paths = {
      "/assets/console/console.css",
      "/assets/console/fonts/IBMPlexSans-400-normal.woff2",
      "/assets/console/fonts/IBMPlexSans-500-normal.woff2",
      "/assets/console/fonts/IBMPlexSans-600-normal.woff2",
      "/assets/console/fonts/IBMPlexMono-400-normal.woff2",
      "/assets/console/fonts/IBMPlexMono-500-normal.woff2",
      "/assets/console/icons.svg",
      "/brand/lockup-dark.svg",
      "/brand/lockup-light.svg",
      "/brand/favicon-32.png",
  };
  gcfg.setup_command = setup_code
                           ? "sudo einheit-f show setup-code"
                           : "sudo einheit-f set ui user <name> role admin";
  // The host name, the version and one line of state, for the login
  // page: what an operator should see before logging in, and nothing
  // a stranger should learn.
  // A login going nowhere in particular lands on the user's own
  // start page (Settings, My preferences).
  gcfg.landing = [raw = adapter.get()](const std::string& user) {
    return einheit::adapters::fw::FwStartPage(*raw, user);
  };
  gcfg.page_extra = [raw = adapter.get()] {
    return einheit::adapters::fw::FwLoginInfo(*raw);
  };
  einheit::ui::auth::InstallAuth(crow_app, authn, &engine, gcfg);
  if (authn.State() != einheit::ui::auth::DirectoryState::Ready) {
    spdlog::warn("no usable web UI account in {}: serving only the setup "
                 "page until `{}` creates one",
                 users_file, gcfg.setup_command);
  }

  einheit::ui::EventStream events(engine);
  events.Mount(crow_app);

  const auto theme =
      einheit::ui::NamedTheme(theme_name);
  CROW_ROUTE(crow_app, "/theme.css")
  ([&engine, theme](const crow::request&) {
    auto body = engine.Render("theme.css",
        einheit::ui::ToJson(theme));
    if (!body) {
      crow::response r{500, body.error().message};
      r.set_header("Content-Type",
                   "text/plain; charset=utf-8");
      return r;
    }
    crow::response r{200, *body};
    r.set_header("Content-Type",
                 "text/css; charset=utf-8");
    r.set_header("Cache-Control", "no-store");
    return r;
  });

  einheit::ui::SetLayoutPrimaryNav(
      einheit::ui::NavToJson(adapter->Nav()));
  einheit::ui::SetLayoutPrimaryBrand(
      adapter->DisplayName());

  einheit::ui::AdapterContext ctx{
      .app = &crow_app,
      .templates = &engine,
      .events = &events,
  };
  adapter->Mount(ctx);

  // Last, after every route: a path nothing serves passes the login
  // check like any other, so only a logged-in caller is told 404.
  einheit::ui::auth::InstallNotFound(crow_app, &engine);

  // Plain HTTP on the same address answers with a redirect to HTTPS
  // and serves nothing.
  einheit::ui::HttpsRedirector redirect;
  if (tls && redirect_port != 0) {
    if (auto ok = redirect.Start(bind, redirect_port, port); !ok) {
      spdlog::warn("no HTTP redirect on {}: {}", bind, ok.error());
    } else {
      spdlog::info("http://{}:{} redirects to https", bind, redirect_port);
    }
  }

  if (auto r = einheit::ui::Run(crow_app, scfg); !r) {
    std::cerr << std::format("server: {}\n",
                             r.error().message);
    stop_watch.store(true);
    if (watch.joinable()) watch.join();
    return 1;
  }
  stop_watch.store(true);
  if (watch.joinable()) watch.join();
  return 0;
}
