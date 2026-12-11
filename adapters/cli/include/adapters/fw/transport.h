/// @file transport.h
/// @brief Local transport for the f appliance CLI.
///
/// Reads BPF maps directly for show commands; forwards control
/// commands to fd over its existing raw ZMQ IPC socket. No
/// MessagePack on the wire — the CLI and daemon share a host.

#ifndef INCLUDE_ADAPTERS_FW_TRANSPORT_H_
#define INCLUDE_ADAPTERS_FW_TRANSPORT_H_

#include <chrono>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "einheit/cli/error.h"
#include "einheit/cli/transport/transport.h"
#include "adapters/fw/log_view.h"
#include "adapters/fw/time_range.h"
#include "einheit/ui/auth/password.h"
#include "f/lease/journal.h"
#include "f/lease/lease.h"
#include "f/paths.h"
#include "f/sysconfig/change_rules.h"
#include "f/sysconfig/features.h"

namespace einheit::adapters::fw {

/// Configuration for the local f transport.
struct FLocalConfig {
  /// bpffs pin path where fd pins its maps.
  std::string pin_path = "/sys/fs/bpf/f";
  /// Raw ZMQ IPC endpoint for fd's control socket.
  std::string fd_socket = "ipc:///run/f/control.sock";
  /// Path to the FWL source file.
  std::string fw_source = "/etc/f/rules.fw";
  /// Path to the fwl compiler.
  std::string fwl_path = "fwl";
  /// Prefixed to the editor's path (f/sysconfig/editors.h), so a test
  /// can put a scripted editor where `/usr/bin/nano` would be. Empty
  /// on a box.
  std::string editor_root;
  /// Where a sandboxed edit's directory is made (policy_editor.h).
  /// systemd's RuntimeDirectory= is relative to /run, so on a box it is
  /// /run/f-edit; a test with a fake systemd-run points it elsewhere.
  std::string edit_run_dir = "/run/f-edit";
  /// The systemd-run and systemctl a sandboxed edit runs. A test points
  /// them at fakes.
  std::string systemd_run = "/usr/bin/systemd-run";
  std::string systemctl = "/usr/bin/systemctl";
  /// Durable state for the POLICY candidate: the configure-mode edit
  /// lock and the stashes a takeover leaves behind.
  ///
  /// The policy lifecycle (`configure` / `commit` / `rollback
  /// candidate` over `/etc/f/*.fw`) used to be a per-process flag, so
  /// two SSH sessions were two `einheit-f` processes that each thought
  /// they had configure mode to themselves — and because this
  /// product's candidate IS the file on disk, each operator's editor
  /// showed them the other's half-finished work. The lock is the
  /// framework's (`confd::AcquireEditLock`), one implementation for
  /// both documents on this box.
  std::string policy_state_dir = "/var/lib/f/policy";
  /// The appliance system configuration: interfaces, zones, services.
  /// The single source of truth for everything the daemons are told.
  std::string system_config = "/etc/f/system.yaml";
  /// Where the generated dnsmasq artifact is installed. Derived from
  /// `system_config`; never hand-edited.
  std::string dnsmasq_conf = "/etc/f/generated/dnsmasq.conf";
  /// Where the generated networkd units are installed.
  std::string networkd_dir = "/etc/systemd/network";
  /// Where the generated sysctl drop-in is installed.
  std::string sysctl_dir = "/etc/sysctl.d";
  /// Where the live kernel knobs are written. A test points this at a
  /// temp tree; nothing else should.
  std::string sysctl_proc_dir = "/proc/sys";
  /// Where fd deposits compiled bundles. Every reload adds one, so
  /// this is the directory that grows without a policy unless
  /// somebody gives it one.
  std::string compiled_dir = ::f::kBundleDir;
  /// The lease database dnsmasq writes. Generated into the dnsmasq
  /// artifact from the same constant the reader uses, so the two
  /// cannot disagree about where it is.
  std::string lease_file = ::f::lease::kLeaseFilePath;
  /// Where the device history lives: when each MAC first appeared and
  /// when it was last seen. Written by whatever looks at the leases.
  std::string device_journal = ::f::lease::kJournalPath;
  /// How often a lease watch re-reads the lease file. Short enough
  /// that plugging a board in and seeing it appear feels immediate,
  /// long enough not to spin on a file.
  std::chrono::milliseconds lease_poll{2000};
  /// The installer, which owns the deployable set. `show install`
  /// runs it rather than keeping a second list of what a box needs:
  /// two enumerations that can disagree is the failure this command
  /// exists to report.
  std::string install_tool = "/usr/bin/f-install";
  /// Path to systemctl. The apply path owns the lifecycle of the
  /// units the model implies (see `f/sysconfig/service_units.h`), and
  /// this is the binary it runs and reads state back out of. A test
  /// bench points it at a stub; nothing else should.
  std::string systemctl_path = "systemctl";
  /// The box's change rules (f/sysconfig/change_rules.h): read before
  /// every apply; `set change-rule` has fd write it.
  std::string change_rules = ::f::sysconfig::kChangeRulesPath;
  /// f-confd's control socket. f-confd owns the commit-confirmed
  /// revert timer, which has to outlive the session that armed it —
  /// so applying the system configuration goes through it whenever it
  /// is running.
  std::string confd_socket = "ipc:///run/f/confd.sock";
  /// The web UI's account file (`set ui user`). einheit-f-ui reads it
  /// as its unprivileged user, so it is written mode 0640 and given
  /// `ui_users_group`; there is no default account in it, or anywhere.
  std::string ui_users_path = "/etc/f/ui-users";
  /// Group the account file is given: the group einheit-f-ui runs as
  /// (`deploy/systemd/einheit-f-ui.service`). Applied only as root.
  std::string ui_users_group = "www-data";
  /// The console's one-time setup code, kept by f-confd, root's alone
  /// (`show setup-code`), and where its certificate's fingerprint is.
  std::string ui_setup_code_path = "/var/lib/f/confd/ui-setup-code";
  std::string ui_tls_dir = "/etc/f/tls";
  /// Where sshd's host keys are (`show ssh`, `show setup-code`).
  std::string ssh_dir = "/etc/ssh";
  /// argon2id cost for new UI passwords. Tests lower it; nothing else
  /// should.
  einheit::ui::auth::HashCost ui_hash_cost;
  /// Reads a new UI password for the account named. Empty means the
  /// real one (`password_prompt.h`): the terminal, or a line of stdin.
  std::function<std::expected<std::string, std::string>(
      const std::string&)>
      read_password;
  /// Where the feature switches are read from. Read on every request,
  /// so `show features` and every refusal say what the file says now;
  /// which commands exist was decided when the CLI started.
  ::f::sysconfig::FeaturePaths features;
  /// `--locked`: the verbs locked.h names are refused, and `edit` runs
  /// the editor in its sandbox (policy_editor.h). The web console's
  /// terminal runs einheit-f so.
  bool locked = false;
  /// The journalctl `show log` runs itself when f-confd is not there
  /// to ask. A test points it at a fake.
  std::string journalctl = "journalctl";
  /// Reads `show log`'s `since` and `until`. Empty: the time range
  /// grammar (log_command.h, DefaultLogTimeParser).
  TimePointParser parse_time;
  /// The clock `show log` reads its period against, seconds since the
  /// epoch, and the box's zone at a time. Empty: the system's, and
  /// BoxZone. A test sets both.
  std::function<int64_t()> log_clock;
  std::function<Zone(int64_t)> log_zone;
};

/// Whether a response says the command did not do what was asked.
///
/// Most refusals in this adapter are not ResponseStatus::Error: a
/// config that fails validation comes back Ok, with `"ok": false` and
/// its diagnostics in the payload, because the renderer draws those
/// diagnostics and an Error envelope has nowhere to put them. The
/// one-shot exit status has to read both, or `check system` on a
/// broken config, and `set` that changed nothing, exit 0 — and a
/// provisioning script cannot tell refusal from success.
auto IsRefusal(const cli::protocol::Response& resp) -> bool;

/// Construct a local transport that reads BPF maps in-process
/// and forwards control commands to fd over raw ZMQ.
/// The JSON fd's table verbs take, from `table <verb>` arguments.
///
/// `args[0]` is the table; every later argument is an entry, except
/// `--force`, and `@<path>`, which is replaced by the prefixes in that
/// file (one per line, `#` comments). With `name_only` (`table reload`)
/// only the name and `--force` are accepted. Exposed so the expansion
/// is testable without a daemon.
auto TableRequestBody(const std::vector<std::string>& args,
                      bool name_only)
    -> std::expected<nlohmann::json, std::string>;

/// The JSON fd's `attach endpoint` takes, from `endpoint attach
/// <ifname> <identity> [<zone>] [ip <addr>]... [mac <mac>]` (IV-A4,
/// IV-A3). The identity is checked here only for being a number; fd
/// refuses 0 and anything past u32, and checks the addresses and the
/// MAC, with the reason. Exposed for the tests.
auto EndpointRequestBody(const std::vector<std::string>& args)
    -> std::expected<nlohmann::json, std::string>;

auto NewFLocalTransport(const FLocalConfig& cfg)
    -> std::expected<
        std::unique_ptr<cli::transport::Transport>,
        cli::Error<cli::transport::TransportError>>;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_TRANSPORT_H_
