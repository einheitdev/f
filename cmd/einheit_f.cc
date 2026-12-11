/// @file einheit_f.cc
/// @brief f firewall appliance CLI. Reads BPF maps directly;
///        talks to fd over raw IPC for control commands.

#include <algorithm>
#include <cstdlib>
#include <format>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <CLI/CLI.hpp>

#include "adapters/fw/adapter.h"
#include "adapters/fw/cli_theme.h"
#include "adapters/fw/log_command.h"
#include "adapters/fw/login_shell.h"
#include "adapters/fw/transport.h"
#include "einheit/cli/auth.h"
#include "einheit/cli/command_tree.h"
#include "einheit/cli/globals.h"
#include "einheit/cli/help.h"
#include "einheit/cli/render/table.h"
#include "einheit/cli/render/terminal_caps.h"
#include "einheit/cli/render/theme.h"
#include "einheit/cli/shell.h"
#include "einheit/cli/workstation_state.h"
#include "f/lease/journal.h"
#include "f/lease/lease.h"
#include "f/sysconfig/change_rules.h"
#include "f/sysconfig/features.h"

namespace {

/// Build the command surface.
///
/// The framework's candidate-config family is **not** registered
/// wholesale. It advertises twenty-one verbs, and this product
/// implements five of them: the rest either answered
/// `Unknown command` or — worse — answered `ok`. `set <path> <value>`
/// and `delete <path>` parsed their arguments, reported `set`, and
/// wrote nothing anywhere, which is how the CLI came to look like two
/// rival configuration systems when one of the two was not a system
/// at all.
///
/// So `config_verbs` is off and the adapter contributes the five it
/// really has, under names that say which document each one governs.
/// `configure`/`commit`/`rollback` are the **policy** candidate; the
/// system configuration is `apply system` and has been all along.
auto BuildTree(einheit::cli::CommandTree& tree,
               einheit::cli::ProductAdapter& adapter)
    -> void {
  (void)einheit::cli::RegisterGlobals(
      tree, einheit::cli::GlobalsOptions{.config_verbs = false});
  for (auto& spec : adapter.Commands()) {
    // A product command takes the place of the framework's of the same
    // path: `logs`, which has no daemon log of its own to print here,
    // is `show log` (the reference says the same, reference.cc).
    tree.by_path.erase(spec.path);
    (void)einheit::cli::Register(
        tree, std::move(spec));
  }
}

}  // namespace

auto main(int argc, char** argv) -> int {
  // As a login shell (the SSH accounts of console users,
  // adapters/fw/login_shell.h), sshd hands this `-einheit-f` or
  // `einheit-f -c "<command>"`; from here on it is a command line like
  // any other.
  const auto login = einheit::adapters::fw::ReadLoginShellArgs(
      std::vector<std::string>(argv, argv + argc));
  if (!login.error.empty()) {
    std::cerr << "einheit-f: " << login.error << "\n";
    return 2;
  }
  std::vector<std::string> login_args = login.args;
  std::vector<char*> login_argv;
  for (auto& a : login_args) login_argv.push_back(a.data());
  login_argv.push_back(nullptr);
  argc = static_cast<int>(login_args.size());
  argv = login_argv.data();

  CLI::App app{"einheit-f — f firewall appliance CLI"};
  app.option_defaults()->ignore_case();
  app.allow_extras();

  // The command list belongs in `--help`.
  //
  // It used to exist only inside the interactive shell, so
  // `einheit-f --help` printed option flags and nothing an operator
  // could act on — and the first thing anybody does with an unfamiliar
  // CLI is ask it what it can do. The tree is built here, before the
  // parse, because CLI11 answers `--help` from inside `parse()`.
  // The feature switches decide which commands exist, and the commands
  // are listed in `--help`, which CLI11 prints while parsing. So the
  // two options that say where the switches are read from are read
  // here first, by hand.
  f::sysconfig::FeaturePaths feature_paths;
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    for (const auto& [flag, into] :
         {std::pair{std::string("--features"), &feature_paths.etc},
          std::pair{std::string("--packaged-features"),
                    &feature_paths.packaged}}) {
      if (arg == flag && i + 1 < argc) *into = argv[i + 1];
      if (arg.starts_with(flag + "=")) {
        *into = arg.substr(flag.size() + 1);
      }
    }
  }
  const auto features = f::sysconfig::LoadFeatures(feature_paths);

  auto adapter = einheit::adapters::fw::NewFwAdapter(features);
  einheit::cli::CommandTree tree;
  BuildTree(tree, *adapter);
  //
  // It is the screen `help` prints, not the index of all of them:
  // the index is a hundred and forty lines, and it buried the options
  // this is asked for as often as it is asked for the commands.
  // As it is laid out: CLI11 would reflow the columns into a
  // paragraph, which it did to the index before this.
  app.get_formatter()->enable_footer_formatting(false);
  app.footer(
      "Commands:\n\n" +
      einheit::cli::help::PlainText(einheit::cli::help::Overview(
          tree, adapter->HelpGroups(), einheit::cli::help::Layout{})) +
      "\n"
      "Run `einheit-f <command>` for one answer, or `einheit-f` with "
      "no command\nfor a shell with completion and history. "
      "`einheit-f help <word>` and\n`einheit-f help all` work from "
      "here too.\n");

  std::string color = "auto";
  std::string format = "table";
  bool ascii = false;
  int width = 0;
  std::string pin_path = "/sys/fs/bpf/f";
  std::string fd_socket = "ipc:///run/f/control.sock";
  std::string fw_source = "/etc/f/rules.fw";
  std::string system_config = "/etc/f/system.yaml";
  std::string dnsmasq_conf = "/etc/f/generated/dnsmasq.conf";
  std::string confd_socket = "ipc:///run/f/confd.sock";
  std::string networkd_dir = "/etc/systemd/network";
  std::string sysctl_dir = "/etc/sysctl.d";
  std::string lease_file = f::lease::kLeaseFilePath;
  std::string device_journal = f::lease::kJournalPath;
  std::string policy_state_dir = "/var/lib/f/policy";
  std::string editor_root;
  std::string edit_run_dir = "/run/f-edit";
  std::string systemd_run = "/usr/bin/systemd-run";
  std::string systemctl = "/usr/bin/systemctl";
  std::string fwl_path = "fwl";
  std::string ui_users = "/etc/f/ui-users";
  std::string change_rules = f::sysconfig::kChangeRulesPath;
  std::string ui_users_group = "www-data";
  bool locked = false;

  app.add_option("--color", color, "always|never|auto");
  app.add_option("--format", format,
                 "table|json|yaml|set — machine-readable output for "
                 "scripts and for pasting somewhere that has no "
                 "80-column terminal");
  app.add_flag("--ascii", ascii, "Force ASCII borders");
  app.add_option("--width", width,
                 "Override detected width");
  app.add_option("--pin-path", pin_path,
                 "BPF map pin directory");
  app.add_option("--socket", fd_socket,
                 "fd control socket endpoint");
  app.add_option("--source", fw_source,
                 "FWL source file path");
  app.add_option("--system-config", system_config,
                 "System configuration: interfaces, zones, "
                 "services");
  app.add_option("--dnsmasq-conf", dnsmasq_conf,
                 "Where the generated dnsmasq config lives");
  app.add_option("--sysctl-dir", sysctl_dir,
                 "Where the generated sysctl drop-in is installed");
  app.add_option("--networkd-dir", networkd_dir,
                 "Where generated networkd units are installed");
  app.add_option("--confd-socket", confd_socket,
                 "f-confd control socket (owns the commit-confirm "
                 "revert timer)");
  app.add_option("--lease-file", lease_file,
                 "dnsmasq's lease database");
  app.add_option("--device-journal", device_journal,
                 "Where device arrival history is recorded");
  app.add_option("--policy-state-dir", policy_state_dir,
                 "Durable state for the policy candidate: the "
                 "configure edit lock and takeover stashes");
  app.add_option("--ui-users", ui_users,
                 "The web UI's account file (`set ui user`)");
  app.add_option("--ui-users-group", ui_users_group,
                 "Group einheit-f-ui runs as, given read access to "
                 "that file; empty leaves the group alone");
  app.add_option("--fwl", fwl_path,
                 "The fwl compiler `commit` and validate-on-save run");
  // Test seams for `edit`: where the editors are, where a sandboxed
  // edit's directory goes, and the systemd it runs in. The editor
  // itself is the system configuration's (`set editor`).
  app.add_option("--editor-root", editor_root,
                 "Prefix to the editors' paths (tests only)")
      ->group("");
  app.add_option("--edit-run-dir", edit_run_dir,
                 "Where a sandboxed edit's directory is made (tests only)")
      ->group("");
  app.add_option("--systemd-run", systemd_run,
                 "The systemd-run a sandboxed edit uses (tests only)")
      ->group("");
  app.add_option("--systemctl", systemctl,
                 "The systemctl a sandboxed edit uses (tests only)")
      ->group("");
  app.add_option("--features", feature_paths.etc,
                 "This box's feature switches (`show features`)");
  app.add_option("--change-rules", change_rules,
                 "This box's change rules (`show change-rules`)");
  app.add_option("--packaged-features", feature_paths.packaged,
                 "The feature switches the image or package ships, "
                 "read when --features does not exist");
  app.add_flag("--locked", locked,
               "Restricted mode, as the web console's terminal runs it: "
               "no shell, $PAGER, or file named on the command line "
               "(long output opens the CLI's own pager), and `edit` runs "
               "the configured editor in a sandbox");

  try {
    app.parse(argc, argv);
  } catch (const CLI::ParseError& e) {
    return app.exit(e);
  }

  using namespace einheit;

  cli::render::CapOverrides ov;
  ov.color = (color == "always"  ? 1
              : color == "never" ? 0
                                 : -1);
  ov.force_ascii = ascii;
  ov.width = static_cast<std::uint16_t>(width);
  const auto caps = cli::render::ApplyOverrides(
      cli::render::DetectTerminal(), ov);

  adapters::fw::FLocalConfig tcfg;
  tcfg.pin_path = pin_path;
  tcfg.fd_socket = fd_socket;
  tcfg.fw_source = fw_source;
  tcfg.system_config = system_config;
  tcfg.dnsmasq_conf = dnsmasq_conf;
  tcfg.networkd_dir = networkd_dir;
  tcfg.sysctl_dir = sysctl_dir;
  tcfg.confd_socket = confd_socket;
  tcfg.lease_file = lease_file;
  tcfg.device_journal = device_journal;
  tcfg.policy_state_dir = policy_state_dir;
  tcfg.editor_root = editor_root;
  tcfg.edit_run_dir = edit_run_dir;
  tcfg.systemd_run = systemd_run;
  tcfg.systemctl = systemctl;
  tcfg.fwl_path = fwl_path;
  tcfg.ui_users_path = ui_users;
  tcfg.ui_users_group = ui_users_group;
  tcfg.features = feature_paths;
  tcfg.change_rules = change_rules;
  tcfg.locked = locked;
  if (locked) {
    // Nothing this process starts may be one the caller chose: no
    // pager, no editor, no shell from the environment. The framework's
    // own main does the same; einheit-f has its own main. `edit` takes
    // its editor from the system configuration, and in this mode runs
    // it in a sandbox (adapters/fw/policy_editor.h).
    for (const char* name : {"PAGER", "EDITOR", "VISUAL", "SHELL"}) {
      unsetenv(name);
    }
  }
  auto tx_result = adapters::fw::NewFLocalTransport(tcfg);
  if (!tx_result) {
    std::cerr << std::format("transport: {}\n",
                             tx_result.error().message);
    return 1;
  }
  auto& tx = *tx_result;
  if (auto r = tx->Connect(); !r) {
    std::cerr << std::format("connect: {}\n",
                             r.error().message);
    return 1;
  }

  using cli::render::OutputFormat;
  auto out_format = OutputFormat::Table;
  if (format == "json") {
    out_format = OutputFormat::Json;
  } else if (format == "yaml") {
    out_format = OutputFormat::Yaml;
  } else if (format == "set") {
    out_format = OutputFormat::Set;
  } else if (format != "table") {
    std::cerr << std::format(
        "unknown --format '{}': expected table, json, yaml or set\n",
        format);
    return 1;
  }

  cli::shell::Shell s;
  s.tx = std::move(tx);
  s.caps = caps;
  s.locked = locked;
  s.format = out_format;
  // The console's palette, and in the console's own terminal the
  // terminal's sixteen colours, which that terminal takes from the
  // page (adapters/fw/cli_theme.h). A `theme use` choice wins.
  {
    std::optional<std::string> saved;
    if (auto st = cli::workstation::Load(cli::workstation::DefaultPath());
        st) {
      saved = st->active_theme;
    }
    const char* where = std::getenv("EINHEIT_TERMINAL");
    s.theme = adapters::fw::CliTheme(
        caps, cli::render::DetectLightTerminal(),
        adapters::fw::IsWebTerminal(where ? where : ""), saved);
    s.named_theme = adapters::fw::NamedFTheme;
  }

  // The caller's identity comes from the OS, and both fields come
  // from the same place.
  //
  // This used to read `s.caller.role = AdminOnly;` with the comment
  // "on the appliance, every SSH session is admin". It resolved the
  // identity and then kept the hardcoded role, so every invocation
  // of this binary was an admin one and the role gate in
  // cli/src/engine.cc could never refuse anything. The premise was
  // also false: the CLI is runnable by any local user, not only by
  // whoever came in over SSH.
  //
  // On failure the role is the LOWEST one, not the highest. An
  // identity that could not be established is not a reason to grant
  // more.
  s.caller.user = "unknown";
  s.caller.role = cli::RoleGate::AnyAuthenticated;
  if (auto id = cli::auth::ResolveLocal(); id) {
    s.caller.user = id->user;
    s.caller.role = id->role;
  } else {
    std::cerr << "warning: could not establish who you are; "
                 "running with the lowest role\n";
  }
  // A login session of anybody but an admin has no pager and no escape
  // to a shell: a pager runs commands, and the role gate is this
  // process's own.
  if (login.login && s.caller.role != cli::RoleGate::AdminOnly) {
    s.locked = true;
  }

  s.tree = std::move(tree);
  s.adapter = std::move(adapter);

  // A features document that cannot be read turns every optional
  // command off. Say so once, here, rather than leaving a shell with
  // half its commands and no reason.
  for (const auto& e : features.errors) {
    std::cerr << e.Format() << "\n";
  }
  if (!features.Ok()) {
    std::cerr << "every optional feature is off until that is fixed "
                 "(`show features`)\n";
  }

  const auto leftovers = app.remaining();
  if (!leftovers.empty()) {
    // A command this box does not have because its feature is off is
    // answered with that, not with "no matching command". Only when
    // the commands it does have do not take the line.
    if (!cli::Parse(s.tree, leftovers, s.caller.role)) {
      if (auto why = adapters::fw::HiddenCommandAnswer(features,
                                                       leftovers)) {
        std::cerr << std::format("error: {}\n", *why);
        return 1;
      }
    }
    // `show log ... follow` and `log explore` run here, not as a
    // request whose answer is rendered afterwards: they do not come
    // back until they are ended (log_command.h). Through a pipe the
    // framework refuses the explorer (it is interactive); a follow
    // never ends, so a pipe, which shows what it caught at the end,
    // would show nothing, and it is refused here.
    const auto bar = std::find(leftovers.begin(), leftovers.end(), "|");
    const std::vector<std::string> command(leftovers.begin(), bar);
    if (auto parsed = cli::Parse(s.tree, command, s.caller.role);
        parsed) {
      if (bar != leftovers.end()) {
        if (auto why = adapters::fw::LogPipeRefusal(*parsed)) {
          std::cerr << std::format("error: {}\n", *why);
          return 1;
        }
      } else if (auto rc = adapters::fw::RunLogCommand(s, *parsed); rc) {
        return *rc;
      }
    }
    auto r = cli::shell::RunOneshot(s, leftovers);
    if (!r) {
      std::cerr << std::format("error: {}\n",
                               r.error().message);
      return 1;
    }
    // Not only an Error envelope: a validation refusal comes back Ok
    // with `"ok": false`, and a script must see that as a failure.
    if (r->response && adapters::fw::IsRefusal(*r->response)) {
      return 1;
    }
    return 0;
  }

  // At the prompt the same three run before dispatch. Not set for a
  // one-shot command: there the framework then leaves its own verbs
  // (`help`, `watch`) to a hook, and this hook has none of them.
  s.pre_dispatch = [](cli::shell::Shell& sh,
                      const cli::ParsedCommand& parsed) {
    return adapters::fw::RunLogCommand(sh, parsed).has_value();
  };
  auto rc = cli::shell::RunShell(s);
  if (!rc) {
    std::cerr << std::format("shell: {}\n",
                             rc.error().message);
    return 1;
  }
  return 0;
}
