/// @file feature_gate.cc
/// @brief The two tables: CLI wire names and console surfaces, each
///     against the features it hangs on. See feature_gate.h.

#include "adapters/fw/feature_gate.h"

#include <map>

namespace einheit::adapters::fw {
namespace {

using ::f::sysconfig::Feature;
using ::f::sysconfig::FeatureSet;

/// Everything `system.yaml` can hold. A box with all of it off has no
/// system document to check, apply or review.
auto SystemDocument() -> FeatureNeed {
  return {{},
          {Feature::kInterfaces, Feature::kVlans, Feature::kIdentity,
           Feature::kZones, Feature::kDhcp, Feature::kDns,
           Feature::kNtp, Feature::kLogForwarding}};
}

/// What the Changes area needs: something it can change (the policy,
/// or a part of system.yaml).
auto ChangeDocument() -> FeatureNeed {
  return {{},
          {Feature::kPolicyEdit, Feature::kInterfaces, Feature::kVlans,
           Feature::kIdentity, Feature::kZones, Feature::kDhcp,
           Feature::kDns, Feature::kNtp, Feature::kLogForwarding}};
}

/// What its history needs: the same, or the configuration in git.
auto ChangeHistory() -> FeatureNeed {
  auto need = ChangeDocument();
  need.any.push_back(Feature::kHistory);
  return need;
}

auto All(std::vector<Feature> features) -> FeatureNeed {
  return {std::move(features), {}};
}

auto Any(std::vector<Feature> features) -> FeatureNeed {
  return {{}, std::move(features)};
}

/// CLI wire name to what it needs. A command that is not here is
/// always registered: reading the datapath (`show status`, `show
/// drops`, `show nat`, `show conntrack`), the daemon's own settings,
/// `reload firewall`, backups.
///
/// A feature added later is its rows here.
auto WireTable() -> const std::map<std::string, FeatureNeed, std::less<>>& {
  static const std::map<std::string, FeatureNeed, std::less<>> kTable = {
      // interfaces: f addresses ports.
      {"iface_set_address", All({Feature::kInterfaces})},
      {"iface_del_address", All({Feature::kInterfaces})},
      {"iface_set_gateway", All({Feature::kInterfaces})},
      {"iface_del_gateway", All({Feature::kInterfaces})},
      {"iface_set_mtu", All({Feature::kInterfaces})},
      {"iface_set_state", All({Feature::kInterfaces})},
      {"route_set", All({Feature::kInterfaces})},
      {"route_delete", All({Feature::kInterfaces})},
      // vlans
      {"vlan_set", All({Feature::kVlans})},
      {"vlan_delete", All({Feature::kVlans})},
      // identity
      {"hostname_set", All({Feature::kIdentity})},
      {"hostname_clear", All({Feature::kIdentity})},
      {"timezone_set", All({Feature::kIdentity})},
      {"timezone_clear", All({Feature::kIdentity})},
      // zones. `set zone` writes the zone's stance to system.yaml and
      // its interfaces and options to the policy, so either keeps it.
      {"iface_set_zone", All({Feature::kZones})},
      {"iface_del_zone", All({Feature::kZones})},
      {"zone_set", Any({Feature::kZones, Feature::kPolicyEdit})},
      {"zone_delete", Any({Feature::kZones, Feature::kPolicyEdit})},
      // dhcp, with what only a DHCP server has.
      {"dhcp_set", All({Feature::kDhcp})},
      {"dhcp_delete", All({Feature::kDhcp})},
      {"dhcp_dns_set", All({Feature::kDhcp})},
      {"dhcp_ntp_set", All({Feature::kDhcp})},
      {"dhcp_gateway_set", All({Feature::kDhcp})},
      {"dhcp_domain_set", All({Feature::kDhcp})},
      {"dhcp_search_set", All({Feature::kDhcp})},
      {"dhcp_lease_set", All({Feature::kDhcp})},
      {"dhcp_static_set", All({Feature::kDhcp})},
      {"dhcp_option_set", All({Feature::kDhcp})},
      {"dhcp_option_delete", All({Feature::kDhcp})},
      {"show_dhcp", All({Feature::kDhcp})},
      {"set_reservation", All({Feature::kDhcp})},
      {"no_reservation", All({Feature::kDhcp})},
      {"show_leases", All({Feature::kDhcp})},
      {"show_device", All({Feature::kDhcp})},
      // dns
      {"dns_set", All({Feature::kDns})},
      {"show_dns", All({Feature::kDns})},
      {"dns_host_set", All({Feature::kDns})},
      {"dns_host_delete", All({Feature::kDns})},
      {"dns_delete", All({Feature::kDns})},
      // ntp
      {"ntp_set", All({Feature::kNtp})},
      {"ntp_delete", All({Feature::kNtp})},
      {"show_time", All({Feature::kNtp})},
      // The services f supervises.
      {"show_services",
       Any({Feature::kDhcp, Feature::kDns, Feature::kNtp})},
      // log-forwarding
      {"log_remote_set", All({Feature::kLogForwarding})},
      {"log_remote_delete", All({Feature::kLogForwarding})},
      // The system document as a whole.
      {"show_system", SystemDocument()},
      {"check_system", SystemDocument()},
      {"apply_system", SystemDocument()},
      {"apply_system_confirmed", SystemDocument()},
      {"apply_system_auto", SystemDocument()},
      {"confirm_system", SystemDocument()},
      {"rollback_system", SystemDocument()},
      {"show_diff_system", SystemDocument()},
      {"discard_system", SystemDocument()},
      {"show_ipv6", Any({Feature::kZones, Feature::kInterfaces})},
      // policy-edit: the candidate, the editor, rules, commit.
      {"configure", All({Feature::kPolicyEdit})},
      {"configure_force", All({Feature::kPolicyEdit})},
      {"show_configure_lock", All({Feature::kPolicyEdit})},
      {"clear_configure_lock", All({Feature::kPolicyEdit})},
      {"commit", All({Feature::kPolicyEdit})},
      {"commit_confirmed", All({Feature::kPolicyEdit})},
      {"check_policy", All({Feature::kPolicyEdit})},
      {"test_policy", All({Feature::kPolicyEdit})},
      {"confirm", All({Feature::kPolicyEdit})},
      {"rollback_now", All({Feature::kPolicyEdit})},
      {"extend_confirm", All({Feature::kPolicyEdit})},
      {"rollback", All({Feature::kPolicyEdit})},
      {"show_diff", All({Feature::kPolicyEdit})},
      {"edit", All({Feature::kPolicyEdit})},
      {"new_file", All({Feature::kPolicyEdit})},
      {"rename_file", All({Feature::kPolicyEdit})},
      {"delete_file", All({Feature::kPolicyEdit})},
      {"set_editor", All({Feature::kPolicyEdit})},
      {"editor_clear", All({Feature::kPolicyEdit})},
      {"show_editor", All({Feature::kPolicyEdit})},
      {"set_rule", All({Feature::kPolicyEdit})},
      {"set_upstream", All({Feature::kPolicyEdit})},
      {"no_upstream", All({Feature::kPolicyEdit})},
      {"insert_rule", All({Feature::kPolicyEdit})},
      {"policy_split", All({Feature::kPolicyEdit})},
      {"policy_join", All({Feature::kPolicyEdit})},
      {"move_rule", All({Feature::kPolicyEdit})},
      {"no_rule", All({Feature::kPolicyEdit})},
      // forwards: a port forward is a policy edit too.
      {"set_forward", All({Feature::kPolicyEdit, Feature::kForwards})},
      {"no_forward", All({Feature::kPolicyEdit, Feature::kForwards})},
      // tables. Declaring one is a policy edit; its entries are not.
      {"set_table", All({Feature::kPolicyEdit, Feature::kTables})},
      {"no_table", All({Feature::kPolicyEdit, Feature::kTables})},
      {"show_tables", All({Feature::kTables})},
      {"table_add", All({Feature::kTables})},
      {"table_del", All({Feature::kTables})},
      {"table_forget", All({Feature::kTables})},
      {"table_replace", All({Feature::kTables})},
      {"table_reload", All({Feature::kTables})},
      {"ban", All({Feature::kTables})},
      {"unban", All({Feature::kTables})},
      // endpoints
      {"endpoint_attach", All({Feature::kEndpoints})},
      {"endpoint_detach", All({Feature::kEndpoints})},
      {"show_endpoints", All({Feature::kEndpoints})},
      // console-users
      {"ui_user_set", All({Feature::kConsoleUsers})},
      {"ui_user_delete", All({Feature::kConsoleUsers})},
      {"show_ui_users", All({Feature::kConsoleUsers})},
      {"show_setup_code", All({Feature::kConsoleUsers})},
      // The box's own update (f-update).
      {"show_update", All({Feature::kUpdates})},
      {"update_check", All({Feature::kUpdates})},
      {"update_download", All({Feature::kUpdates})},
      {"update_apply", All({Feature::kUpdates})},
      {"update_confirm", All({Feature::kUpdates})},
      {"update_rollback", All({Feature::kUpdates})},
      {"update_channel", All({Feature::kUpdates})},
      // The box's Prometheus endpoint (f-metrics).
      {"metrics_set", All({Feature::kMetrics})},
      {"show_metrics", All({Feature::kMetrics})},
      {"metrics_password_set", All({Feature::kMetrics})},
      {"metrics_password_delete", All({Feature::kMetrics})},
      // The backups the box keeps by itself (f-backup).
      {"show_backups", All({Feature::kBackups})},
      {"backup_now", All({Feature::kBackups})},
      {"backup_schedule_set", All({Feature::kBackups})},
      {"backup_keep_set", All({Feature::kBackups})},
      {"backup_restore", All({Feature::kBackups})},
      {"backup_delete", All({Feature::kBackups})},
      // The configuration's history (f-history).
      {"show_history", All({Feature::kHistory})},
      {"history_remote_set", All({Feature::kHistory})},
      {"history_remote_delete", All({Feature::kHistory})},
      {"history_push", All({Feature::kHistory})},
      {"history_restore", All({Feature::kHistory})},
      // ssh: f runs sshd and keeps its keys.
      {"show_ssh", All({Feature::kSsh})},
      {"ssh_set", All({Feature::kSsh})},
      {"ssh_delete", All({Feature::kSsh})},
      {"show_ssh_keys", All({Feature::kSsh})},
      {"ssh_key_add", All({Feature::kSsh})},
      {"ssh_key_delete", All({Feature::kSsh})},
      // console-lan: a certificate is for a console reached over a
      // network; one kept on loopback is reached through SSH.
      {"ui_certificate_set",
       All({Feature::kConsoleUsers, Feature::kConsoleLan})},
  };
  return kTable;
}

/// The feature whose being off is the reason `need` is not met.
auto Blocker(const FeatureNeed& need, const FeatureSet& features)
    -> std::optional<Feature> {
  for (const auto f : need.all) {
    if (!features.Enabled(f)) return f;
  }
  if (need.any.empty()) return std::nullopt;
  for (const auto f : need.any) {
    if (features.Enabled(f)) return std::nullopt;
  }
  return need.any.front();
}

}  // namespace

auto NeedOfWire(std::string_view wire) -> FeatureNeed {
  const auto& table = WireTable();
  const auto it = table.find(wire);
  return it == table.end() ? FeatureNeed{} : it->second;
}

auto GatedWires() -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& [wire, need] : WireTable()) out.push_back(wire);
  return out;
}

auto Met(const FeatureNeed& need, const FeatureSet& features) -> bool {
  return !Blocker(need, features).has_value();
}

auto RefusalFor(std::string_view wire, const FeatureSet& features)
    -> std::optional<std::string> {
  const auto need = NeedOfWire(wire);
  const auto blocker = Blocker(need, features);
  if (!blocker) return std::nullopt;
  if (need.any.size() > 1 && need.all.empty() && features.Ok()) {
    // Nothing it could show or change is on; naming one feature of
    // eight would send the reader to the wrong line.
    std::string keys;
    for (const auto f : need.any) {
      if (!keys.empty()) keys += ", ";
      keys += ::f::sysconfig::InfoOf(f).key;
    }
    return "Nothing this command works on is turned on on this box (" +
           (features.source.empty() ? std::string("features.yaml")
                                    : features.source) +
           "; it needs one of: " + keys + ")";
  }
  return features.WhyOff(*blocker);
}

auto FeatureLabel(std::string_view wire) -> std::string {
  const auto need = NeedOfWire(wire);
  std::string out;
  for (const auto f : need.all) {
    if (!out.empty()) out += " + ";
    out += ::f::sysconfig::InfoOf(f).key;
  }
  std::string any;
  for (const auto f : need.any) {
    if (!any.empty()) any += " / ";
    any += ::f::sysconfig::InfoOf(f).key;
  }
  // The whole document: eight keys in a table cell say less than the
  // word for them.
  if (need.any.size() == SystemDocument().any.size()) any = "any system";
  if (!any.empty()) {
    if (!out.empty()) out += " + ";
    out += any;
  }
  return out;
}

auto ConsoleSurfaces() -> const std::vector<ConsoleSurface>& {
  static const std::vector<ConsoleSurface> kSurfaces = {
      // -- policy-edit ------------------------------------------------
      {"nav", "policy.rules", "Rules: the rule builder",
       All({Feature::kPolicyEdit})},
      {"nav", "policy.editor", "Editor: the policy text",
       All({Feature::kPolicyEdit})},
      {"nav", "policy.changes", "Changes: candidates and their history",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/rules", "rule builder page",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/rules/preview", "rule preview",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/rules/parse", "rule FWL read into the form (POST)",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/rules/edit", "rule edit (POST)",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/editor", "editor page",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/vocab.json", "editor vocabulary",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/editor/check", "editor check (POST)",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/editor/save", "editor save (POST)",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/editor/test", "editor test (POST)",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/review", "policy candidate review",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/apply", "apply the candidate (POST)",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/confirm", "confirm (POST)",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/revert", "revert (POST)",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/extend", "extend the window (POST)",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/discard", "discard the candidate (POST)",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/rebase", "rebase the candidate (POST)",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/changes", "changes list",
       All({Feature::kPolicyEdit})},
      {"route", "/policy/changes/<id>", "one change",
       All({Feature::kPolicyEdit})},
      {"route", "/network/zone",
       "move ports between the policy's zones (POST)",
       All({Feature::kPolicyEdit})},
      {"form", "detail-zone",
       "interface detail: the policy zone a port is filtered in",
       All({Feature::kPolicyEdit})},
      {"form", "if-range",
       "interfaces: select rows and move them to a zone",
       All({Feature::kPolicyEdit})},
      // -- dns, ntp, routes, log forwarding: a page each ---------------
      {"nav", "network.dns", "DNS: forwarders and host records",
       All({Feature::kDns})},
      {"route", "/network/dns", "DNS page", All({Feature::kDns})},
      {"route", "/network/edit#dns", "a zone's DNS forwarder",
       All({Feature::kDns})},
      {"route", "/network/edit#dns_off", "remove a DNS forwarder",
       All({Feature::kDns})},
      {"route", "/network/edit#dns_host", "a DNS host record",
       All({Feature::kDns})},
      {"route", "/network/edit#dns_host_off", "remove a DNS host record",
       All({Feature::kDns})},
      {"nav", "network.ntp", "NTP: time sources and served zones",
       All({Feature::kNtp})},
      {"route", "/network/ntp", "NTP page", All({Feature::kNtp})},
      {"route", "/network/ntp/clock", "the clock's refresh",
       All({Feature::kNtp})},
      {"route", "/network/edit#ntp", "the time service of a zone",
       All({Feature::kNtp})},
      {"route", "/network/edit#ntp_off", "remove a time service",
       All({Feature::kNtp})},
      {"nav", "network.routes", "Routes: static routes",
       All({Feature::kInterfaces})},
      {"route", "/network/routes", "routes page",
       All({Feature::kInterfaces})},
      {"route", "/network/routes/kernel", "the kernel table's refresh",
       All({Feature::kInterfaces})},
      {"route", "/network/edit#route", "a static route",
       All({Feature::kInterfaces})},
      {"route", "/network/edit#route_off", "remove a static route",
       All({Feature::kInterfaces})},
      {"nav", "network.logging", "Logging: where the log is copied to",
       All({Feature::kLogForwarding})},
      {"route", "/network/logging", "remote logging page",
       All({Feature::kLogForwarding})},
      {"route", "/network/logging/test", "write a test line (POST)",
       All({Feature::kLogForwarding})},
      {"route", "/network/edit#log_remote", "a log collector",
       All({Feature::kLogForwarding})},
      {"route", "/network/edit#log_remote_off", "remove a log collector",
       All({Feature::kLogForwarding})},
      // -- forwards ---------------------------------------------------
      {"nav", "policy.forwards", "Forwards: port forwards, by zone",
       All({Feature::kPolicyEdit, Feature::kForwards})},
      {"route", "/policy/forwards", "port forwards page",
       All({Feature::kPolicyEdit, Feature::kForwards})},
      {"route", "/policy/forwards/edit",
       "add, change or remove a forward (POST)",
       All({Feature::kPolicyEdit, Feature::kForwards})},
      {"form", "forward-sheet", "forwards: a port forward",
       All({Feature::kPolicyEdit, Feature::kForwards})},
      // -- tables -----------------------------------------------------
      {"nav", "policy.tables", "Tables", All({Feature::kTables})},
      {"route", "/policy/tables", "tables page",
       All({Feature::kTables})},
      {"route", "/policy/tables/entries", "add or remove entries (POST)",
       All({Feature::kTables})},
      {"route", "/traffic/forget", "forget a learned entry (POST)",
       All({Feature::kTables})},
      {"route", "/policy/tables/declare", "declare a table (POST)",
       All({Feature::kPolicyEdit, Feature::kTables})},
      {"route", "/policy/tables/check", "check a declaration (POST)",
       All({Feature::kPolicyEdit, Feature::kTables})},
      {"form", "entries-step",
       "tables: make a table writable (a declaration)",
       All({Feature::kPolicyEdit, Feature::kTables})},
      // -- the system document ---------------------------------------
      {"nav", "network.review", "Network change: the system candidate",
       SystemDocument()},
      {"route", "/network/review", "system candidate review",
       SystemDocument()},
      {"route", "/network/apply", "apply system (POST)",
       SystemDocument()},
      {"route", "/network/confirm", "confirm system (POST)",
       SystemDocument()},
      {"route", "/network/revert", "rollback system (POST)",
       SystemDocument()},
      {"route", "/network/discard", "discard the system candidate (POST)",
       SystemDocument()},
      {"form", "review-network",
       "interfaces: the Review network change button",
       SystemDocument()},
      // -- interfaces, zones, vlans: ops of POST /network/edit --------
      {"route", "/network/edit#address", "set or clear a port's address",
       All({Feature::kInterfaces})},
      {"form", "detail-address", "interface detail: address form",
       All({Feature::kInterfaces})},
      {"text", "cli:set-mtu-link",
       "interface detail: the `set mtu` / `set link` hint",
       All({Feature::kInterfaces})},
      {"route", "/network/edit#zone",
       "put a port in a system zone, or take it out",
       All({Feature::kZones})},
      {"route", "/network/edit#new_zone", "declare a system zone",
       All({Feature::kZones})},
      {"form", "detail-syszone",
       "interface detail: service zone form", All({Feature::kZones})},
      {"route", "/network/edit#vlan", "add a VLAN to a port",
       All({Feature::kVlans})},
      {"form", "detail-vlan", "interface detail: add-VLAN form",
       All({Feature::kVlans})},
      // -- ssh -------------------------------------------------------
      {"route", "/settings/ssh", "Settings, Access, SSH: sshd's settings "
       "(POST)", All({Feature::kSsh})},
      {"route", "/settings/ssh/keys",
       "My account, SSH keys; everybody's keys (POST)",
       All({Feature::kSsh})},
      {"panel", "access-ssh", "Settings, Access: the SSH server and "
       "everybody's keys", All({Feature::kSsh})},
      {"panel", "account-ssh", "My account: your SSH keys",
       All({Feature::kSsh})},
      // -- console-users: the console's own accounts ------------------
      {"route", "/settings/access/users",
       "Settings, Access: make, change or remove a console account "
       "(POST)",
       All({Feature::kConsoleUsers})},
      {"panel", "access-users", "Settings, Access: the console's accounts",
       All({Feature::kConsoleUsers})},
      {"route", "/account/password", "My account: a new password (POST)",
       All({Feature::kConsoleUsers})},
      {"panel", "account-password", "My account: the password form",
       All({Feature::kConsoleUsers})},
      // -- updates ---------------------------------------------------
      {"nav", "system.updates", "Updates: the box's own update",
       All({Feature::kUpdates})},
      {"route", "/settings/updates", "Updates page",
       All({Feature::kUpdates})},
      {"route", "/settings/updates/<verb>",
       "check, download, apply, confirm, rollback, channel (POST)",
       All({Feature::kUpdates})},
      // -- metrics ---------------------------------------------------
      {"nav", "system.monitoring", "Monitoring: the metrics endpoint",
       All({Feature::kMetrics})},
      {"route", "/settings/monitoring", "Monitoring page",
       All({Feature::kMetrics})},
      {"route", "/settings/monitoring/password",
       "the metrics account (POST)", All({Feature::kMetrics})},
      {"route", "/settings/monitoring/sample", "one scrape, for a look",
       All({Feature::kMetrics})},
      {"route", "/network/edit#metrics", "the metrics settings",
       All({Feature::kMetrics})},
      // -- backups ---------------------------------------------------
      {"route", "/settings/backup/now", "take a backup now (POST)",
       All({Feature::kBackups})},
      {"route", "/settings/backup/schedule",
       "the backup schedule and retention (POST)",
       All({Feature::kBackups})},
      {"route", "/settings/backup/stored/<id>/<what>",
       "a stored backup: download, check, restore, delete",
       All({Feature::kBackups})},
      {"panel", "backup-stored", "Backup: the backups the box keeps",
       All({Feature::kBackups})},
      // -- history ---------------------------------------------------
      {"nav", "system.history", "History: the configuration in git",
       All({Feature::kHistory})},
      {"route", "/settings/history", "History page",
       All({Feature::kHistory})},
      {"route", "/settings/history/<what>",
       "a commit, its restore, the remote, a push",
       All({Feature::kHistory})},
      // -- the Changes area -------------------------------------------
      {"nav", "changes", "Changes: every change, whatever it touches",
       ChangeHistory()},
      {"nav", "changes.pending", "Changes, Pending: the candidates",
       ChangeDocument()},
      {"nav", "changes.history", "Changes, History: every change that "
       "ended", ChangeHistory()},
      {"route", "/changes", "the Changes area", ChangeHistory()},
      {"route", "/changes/pending", "the candidates, by group",
       ChangeDocument()},
      {"route", "/changes/pending/<group>", "one group of the candidates",
       ChangeDocument()},
      {"route", "/changes/live", "the change that waits",
       ChangeDocument()},
      {"route", "/changes/live/<group>", "one group of the change that "
       "waits", ChangeDocument()},
      {"route", "/changes/state", "the area's refresh", ChangeHistory()},
      {"route", "/changes/viewed", "tick a group viewed (POST)",
       ChangeDocument()},
      {"route", "/changes/discard", "take a group back (POST)",
       ChangeDocument()},
      {"route", "/changes/rebase", "rebase the candidate (POST)",
       All({Feature::kPolicyEdit})},
      {"route", "/changes/apply", "apply the change (POST)",
       ChangeDocument()},
      {"route", "/changes/confirm", "confirm the change (POST)",
       ChangeDocument()},
      {"route", "/changes/revert", "revert the change now (POST)",
       ChangeDocument()},
      {"route", "/changes/extend", "a longer window (POST)",
       ChangeDocument()},
      {"route", "/changes/history", "every change that ended",
       ChangeHistory()},
      {"route", "/changes/history/<key>", "one change, or a commit",
       ChangeHistory()},
      {"route", "/changes/log", "the change log", ChangeDocument()},
      {"route", "/changes/remote", "the history's remote and its push",
       All({Feature::kHistory})},
      {"route", "/changes/record/<id>", "one policy change as recorded",
       All({Feature::kPolicyEdit})},
      // -- dhcp ------------------------------------------------------
      {"nav", "network.dhcp", "DHCP: servers and reservations",
       All({Feature::kDhcp})},
      {"route", "/network/dhcp", "DHCP page", All({Feature::kDhcp})},
      {"nav", "traffic.leases", "Leases: who holds an address, live",
       All({Feature::kDhcp})},
      {"route", "/traffic/leases", "Leases page", All({Feature::kDhcp})},
      {"route", "/traffic/leases/rows", "the lease list's refresh",
       All({Feature::kDhcp})},
      {"route", "/traffic/leases/inspect", "one device and its history",
       All({Feature::kDhcp})},
      {"route", "/traffic/leases/history", "the box's lease events",
       All({Feature::kDhcp})},
      {"route", "/traffic/leases/events", "the stream that says a lease "
       "changed", All({Feature::kDhcp})},
      // -- web-terminal ----------------------------------------------
      {"route", "/terminal", "the terminal, a page of its own",
       All({Feature::kWebTerminal})},
      {"route", "/terminal/stream", "the terminal's socket",
       All({Feature::kWebTerminal})},
      {"route", "/terminal/sessions", "the caller's terminals",
       All({Feature::kWebTerminal})},
      {"route", "/account/terminals/close",
       "My account: end one of your terminals (POST)",
       All({Feature::kWebTerminal})},
      {"panel", "account-terminals", "My account: your terminals",
       All({Feature::kWebTerminal})},
      {"form", "terminal-drawer", "the terminal button and its drawer",
       All({Feature::kWebTerminal})},
      {"route", "/network/edit#dhcp", "a zone's DHCP server",
       All({Feature::kDhcp})},
      {"route", "/network/edit#dhcp_off", "remove a DHCP server",
       All({Feature::kDhcp})},
      {"route", "/network/edit#reservation", "add or change a reservation",
       All({Feature::kDhcp})},
      {"route", "/network/edit#reservation_off", "remove a reservation",
       All({Feature::kDhcp})},
      {"form", "dhcp-server-sheet", "DHCP: a server's settings",
       All({Feature::kDhcp})},
      {"form", "dhcp-reservation-sheet", "DHCP: a reservation",
       All({Feature::kDhcp})},
  };
  return kSurfaces;
}

auto ConsoleAllows(std::string_view id, const FeatureSet& features)
    -> bool {
  return !ConsoleRefusal(id, features).has_value();
}

auto ConsoleRefusal(std::string_view id, const FeatureSet& features)
    -> std::optional<std::string> {
  for (const auto& s : ConsoleSurfaces()) {
    if (s.id != id) continue;
    const auto blocker = Blocker(s.need, features);
    if (!blocker) return std::nullopt;
    return features.WhyOff(*blocker);
  }
  return std::nullopt;
}

auto FeaturesJson(const FeatureSet& features) -> nlohmann::json {
  using nlohmann::json;
  json out;
  out["ok"] = features.Ok();
  out["profile"] = ::f::sysconfig::ProfileName(features.profile);
  out["source"] = features.source;
  out["summary"] = features.Summary();
  out["errors"] = json::array();
  for (const auto& e : features.errors) {
    out["errors"].push_back(e.Format());
  }
  out["on"] = json::object();
  out["features"] = json::array();
  for (const auto& row : ::f::sysconfig::FeatureTable()) {
    const auto state = features.State(row.id);
    out["on"][row.key] = state.on;
    out["features"].push_back(
        {{"feature", row.key},
         {"title", row.title},
         {"state", state.on ? "on" : "off"},
         {"origin", ::f::sysconfig::FeatureOriginName(state.origin)},
         {"gates", row.gates}});
  }
  return out;
}

}  // namespace einheit::adapters::fw
