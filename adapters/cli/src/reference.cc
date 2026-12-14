/// @file reference.cc
/// @brief The CLI reference page, generated. See reference.h.

#include "adapters/fw/reference.h"

#include "adapters/fw/feature_gate.h"
#include "adapters/fw/help_topics.h"
#include "einheit/cli/help.h"

#include <algorithm>
#include <format>
#include <map>
#include <set>

namespace einheit::adapters::fw {
namespace {

using einheit::cli::CommandSpec;
using einheit::cli::RoleGate;

auto RoleWord(RoleGate role) -> std::string {
  switch (role) {
    case RoleGate::AdminOnly: return "admin";
    case RoleGate::OperatorOrAdmin: return "operator";
    case RoleGate::AnyAuthenticated: break;
  }
  return "any";
}

/// The first sentence of a help text, on one line, safe in a table.
/// A dash set as a pause becomes a comma: the page is plain text that
/// people paste, and the dash is not on every keyboard that reads it.
auto FirstSentence(std::string help) -> std::string {
  const std::string dash = "\xe2\x80\x94";
  for (auto at = help.find(dash); at != std::string::npos;
       at = help.find(dash)) {
    std::size_t from = at;
    std::size_t to = at + dash.size();
    if (from > 0 && help[from - 1] == ' ') --from;
    if (to < help.size() && help[to] == ' ') ++to;
    help.replace(from, to - from, ", ");
  }
  std::string out;
  for (std::size_t i = 0; i < help.size(); ++i) {
    const char c = help[i];
    if (c == '\n') break;
    if (c == '.' && (i + 1 == help.size() || help[i + 1] == ' ')) {
      out.push_back(c);
      break;
    }
    if (c == '|') {
      out += "\\|";
    } else {
      out.push_back(c);
    }
  }
  return out;
}

auto Cell(const std::string& text) -> std::string {
  std::string out;
  for (const char c : text) {
    if (c == '|') {
      out += "\\|";
    } else {
      out.push_back(c);
    }
  }
  return out;
}

auto Verb(const std::string& path) -> std::string {
  return path.substr(0, path.find(' '));
}

}  // namespace

auto PipelineOf(const CommandSpec& spec) -> std::string {
  const auto& w = spec.wire_command;
  static const std::set<std::string> kPolicyEdit = {
      "set_rule", "no_rule", "insert_rule", "move_rule", "set_forward",
      "no_forward", "policy_split", "policy_join", "policy_file_add",
      "policy_file_rename", "policy_file_remove",
      "set_table", "no_table", "set_upstream", "no_upstream"};
  static const std::set<std::string> kSystemEdit = {
      "iface_set_address", "iface_del_address", "iface_set_gateway",
      "iface_del_gateway", "zone_set",
      "zone_delete", "iface_set_zone", "iface_del_zone", "dhcp_set",
      "dhcp_delete", "dns_set", "dns_delete", "dns_host_set",
      "dns_host_delete", "dhcp_dns_set",
      "dhcp_ntp_set", "dhcp_gateway_set", "dhcp_domain_set",
      "dhcp_search_set", "dhcp_lease_set", "dhcp_static_set",
      "dhcp_option_set", "dhcp_option_delete",
      "hostname_set", "hostname_clear", "timezone_set",
      "timezone_clear", "ntp_set", "ntp_delete", "route_set",
      "route_delete", "vlan_set", "vlan_delete", "log_remote_set",
      "log_remote_delete", "set_reservation", "no_reservation",
      "ssh_set", "ssh_delete", "metrics_set", "log_retention_set",
      "set_editor", "editor_clear"};
  static const std::set<std::string> kOpens = {
      "commit_confirmed", "apply_system_confirmed", "apply_system_auto",
      "update_apply"};
  static const std::set<std::string> kNoWindow = {
      "commit", "apply_system", "rollback_system", "load_config"};
  static const std::set<std::string> kEnds = {
      "confirm", "rollback_now", "extend_confirm", "confirm_system",
      "confirm_firewall", "update_confirm", "update_rollback"};
  static const std::set<std::string> kCandidate = {
      "configure", "configure_force", "rollback", "discard_system",
      "check_policy", "test_policy", "check_system", "edit", "new_file",
      "rename_file", "delete_file", "backup_restore", "history_restore"};
  static const std::set<std::string> kImmediate = {
      "table_add", "table_del", "table_forget", "table_replace",
      "table_reload", "table_list", "ban", "unban", "endpoint_attach",
      "endpoint_detach",
      "log_level_set", "autoreload_set", "autoreload_off",
      "change_rule_set",
      "conntrack_set", "conntrack_clear", "l7_set", "iface_set_mtu",
      "iface_set_state",
      "ui_user_set", "ui_user_delete", "ui_certificate_set",
      "save_config",
      "clear_configure_lock", "update_check", "update_download",
      "update_channel", "ssh_key_add", "ssh_key_delete", "backup_now",
      "backup_schedule_set", "backup_keep_set", "backup_delete",
      "history_remote_set", "history_remote_delete", "history_push", "service_restart",
      "metrics_password_set", "metrics_password_delete"};
  if (w == "zone_set" || w == "zone_delete") {
    return "system (the zone, its stance) or policy (`interfaces`, "
           "`drop-events`, `stats`, `policy`): each its own candidate "
           "and window";
  }
  if (kPolicyEdit.contains(w)) {
    return "policy: joins the candidate in `configure`; outside it, "
           "applied with a confirm window";
  }
  if (kSystemEdit.contains(w)) {
    return "system: staged in `configure`; outside it, applied with a "
           "confirm window";
  }
  if (kOpens.contains(w)) return "applies and opens a confirm window";
  if (w == "reload_firewall") {
    return "applies the file; `confirmed <minutes>` opens a window";
  }
  if (kNoWindow.contains(w)) return "applies with NO window";
  if (kEnds.contains(w)) return "ends or extends a window";
  if (kCandidate.contains(w)) return "works on the candidate";
  if (kImmediate.contains(w)) {
    return "immediate, not through the pipeline";
  }
  if (w.starts_with("show_") || spec.path.starts_with("show ") ||
      w == "log_explore") {
    return "reads";
  }
  // The framework's own verbs carry no wire command.
  if (w.empty()) return "shell";
  return {};
}

auto Usage(const CommandSpec& spec) -> std::string {
  std::string out = spec.path;
  for (std::size_t i = 0; i < spec.args.size(); ++i) {
    const auto& a = spec.args[i];
    const bool last = i + 1 == spec.args.size();
    std::string name = "<" + a.name + ">";
    // A flag that is a literal word is shown as the word.
    // So is a keyword with its text: `comment <text>`.
    if (a.name.find('-') != std::string::npos || a.name == "force" ||
        a.name.find(' ') != std::string::npos) {
      name = a.name;
    }
    if (last && spec.variadic) name += "...";
    out += a.required ? " " + name : " [" + name + "]";
  }
  return out;
}

auto RenderCliReference(std::vector<CommandSpec> product,
                        std::vector<CommandSpec> framework,
                        std::string_view notes) -> std::string {
  auto by_path = [](const CommandSpec& a, const CommandSpec& b) {
    return a.path < b.path;
  };
  // A product command takes the place of the framework's of the same
  // path, as it does in the shell (cmd/einheit_f.cc, BuildTree).
  std::erase_if(framework, [&](const CommandSpec& f) {
    return std::any_of(product.begin(), product.end(),
                       [&](const CommandSpec& p) {
                         return p.path == f.path;
                       });
  });
  std::sort(product.begin(), product.end(), by_path);
  std::sort(framework.begin(), framework.end(), by_path);

  std::string out;
  out += "# CLI reference\n\n";
  out += "<!-- GENERATED from the commands `einheit-f` registers. Do "
         "not edit: change the command's help in "
         "adapters/cli/src/adapter.cc, or the hand-written notes in "
         "docs/reference/cli-notes.md, and run "
         "`F_UPDATE_CLI_REFERENCE=1 build/tests/test_fw_cli_reference`. "
         "The test `CliReference.TheCheckedInPageIsWhatTheCommandsSay` "
         "fails while this file differs. -->\n\n";
  out += "`einheit-f` is both a one-shot command and an interactive "
         "shell. Run it with a command as arguments to get one answer "
         "and exit; run it with no arguments to get a prompt with "
         "completion, history and a status bar. `help <command>` "
         "prints a command's full help; the tables below carry its "
         "first sentence.\n\n";
  out += "The **role** is the least one that may run the command: "
         "`any` caller, an `operator`, or an `admin` (root, or the "
         "`f-operator` / `f-admin` groups). **Goes through** says how "
         "the command relates to the change pipeline (candidate, "
         "check, test, apply with a confirm window, confirm or "
         "revert), which the notes below describe.\n\n";
  out += "**Feature** is the feature switch a command hangs on "
         "([features.md](features.md)). This page lists every "
         "command f has; a box registers only those whose features "
         "are on, so on a host firewall or a Kubernetes node `help`, "
         "completion and the overview show fewer, and typing one of "
         "the others answers with the feature that is off. `a + b` "
         "needs both, `a / b` needs either, `any system` is any "
         "feature that lives in `system.yaml`, and `-` is always "
         "there. `einheit-f show features` says what this box "
         "has.\n\n";
  out += std::format("{} commands, and {} of the shell's own.\n\n",
                     product.size(), framework.size());

  // The same screen `help` prints, from the same groups, so the
  // page and the shell start a reader in the same place.
  einheit::cli::CommandTree tree;
  for (const auto& c : product) (void)einheit::cli::Register(tree, c);
  for (const auto& c : framework) (void)einheit::cli::Register(tree, c);
  out += "## Where to start\n\n";
  out += "`help` in the shell, or `einheit-f help` outside it, prints "
         "the screen below. `help <word>` lists the commands that "
         "start with a word (`help set`), `help <command>` shows one "
         "with its arguments and an example, and `help all` is the "
         "whole index.\n\n";
  out += "```\n";
  out += einheit::cli::help::PlainText(einheit::cli::help::Overview(
      tree, FwHelpGroups(), einheit::cli::help::Layout{}));
  out += "```\n\n";

  out += "## Commands\n";
  std::string verb;
  for (const auto& c : product) {
    if (Verb(c.path) != verb) {
      verb = Verb(c.path);
      out += std::format("\n### {}\n\n", verb);
      out += "| Command | Role | Feature | Goes through | What it "
             "does |\n";
      out += "|---|---|---|---|---|\n";
    }
    const auto feature = FeatureLabel(c.wire_command);
    out += std::format("| `{}` | {} | {} | {} | {} |\n",
                       Cell(Usage(c)), RoleWord(c.role),
                       feature.empty() ? "-" : feature,
                       Cell(PipelineOf(c)), FirstSentence(c.help));
  }

  out += "\n## The shell's own commands\n\n";
  out += "| Command | Role | What it does |\n|---|---|---|\n";
  for (const auto& c : framework) {
    out += std::format("| `{}` | {} | {} |\n", Cell(Usage(c)),
                       RoleWord(c.role), FirstSentence(c.help));
  }
  out += "\n";
  out += notes;
  if (out.empty() || out.back() != '\n') out += '\n';
  return out;
}

}  // namespace einheit::adapters::fw
