/// @file ui_adapter.h
/// @brief Factory for the f firewall web UI adapter.

#ifndef INCLUDE_ADAPTERS_FW_UI_ADAPTER_H_
#define INCLUDE_ADAPTERS_FW_UI_ADAPTER_H_

#include <functional>
#include <memory>
#include <string>

#include <nlohmann/json.hpp>

#include "adapters/fw/account_page.h"
#include "einheit/ui/adapter.h"

namespace einheit::adapters::fw {

/// Configuration for the f UI adapter.
///
/// No pin path: every page reads the daemon over `fd_socket`. The
/// adapter used to open the pinned maps itself, which is how it came to
/// carry its own copy of the v0.1 per-rule-counter defect, unreached by
/// the fix on the daemon side.
struct FwUiConfig {
  /// Raw ZMQ IPC endpoint for fd's control socket.
  std::string fd_socket = "ipc:///run/f/control.sock";
  /// This box's feature switches (docs/reference/features.md): what
  /// is off has no navigation entry, no page, no form and no route.
  /// Read again whenever the file changes.
  std::string features_path = "/etc/f/features.yaml";
  /// The shape the image ships, read when `features_path` is absent.
  std::string features_packaged = "/usr/share/f/features.yaml";
  /// Sampling interval in milliseconds: how often fd is asked and the
  /// history gains a point.
  int sample_interval_ms = 1000;
  /// Directory of the firewall's own logos, scripts and the FWL
  /// vocabulary, served at `/brand`. Empty selects the one the build
  /// knows.
  std::string assets_dir;
  /// The dashboard's own state: policy candidates, the pending change,
  /// the change log.
  std::string state_dir = "/var/lib/f/ui";
  /// The most the history may take on disk under `state_dir/history`:
  /// half a megabyte a series for a year of it. 0 keeps it in memory.
  uint64_t history_bytes = 64ULL * 1024 * 1024;
  /// Where `einheit-f` keeps its configure lock: the dashboard takes
  /// the same one while a change of its own is unconfirmed.
  std::string policy_state_dir = "/var/lib/f/policy";
  /// The compiler, for `fwl check` and `fwl test` on a candidate.
  std::string fwl_path = "/usr/bin/fwl";
  /// f-confd's control socket: the system configuration is applied,
  /// counted down and reverted there.
  std::string confd_socket = "ipc:///run/f/confd.sock";
  /// f-terminal's socket: the terminal's sessions (include/f/terminal.h).
  std::string terminal_socket = "/run/f/terminal.sock";
  /// The system configuration Network, Interfaces reads and edits.
  std::string system_config = "/etc/f/system.yaml";
  /// The box's change rules: what an apply must have gone through
  /// (docs/reference/change-rules.md). Read for every review and
  /// apply; an admin sets one under Settings, and fd writes the file.
  std::string change_rules_path = "/etc/f/change-rules.yaml";
  /// Where sshd's host keys are (Settings, Access, SSH), and the
  /// systemctl ssh.service's state is read with.
  std::string ssh_dir = "/etc/ssh";
  std::string systemctl = "systemctl";
  /// The console's accounts (the framework's file): My account checks a
  /// current password against it. Only f-confd writes it.
  std::string users_file = "/etc/f/ui-users";
  /// How long a session lasts unused, and at most: what My account says.
  int session_idle_min = 15;
  int session_max_h = 12;
  /// Where this console listens, as it decided at its start (Settings,
  /// Access).
  ConsoleListenInfo listen;
  /// End this process so that its supervisor starts it again: called
  /// a moment after the console's certificate was replaced, because a
  /// server reads its certificate once. Unset: nothing restarts, and
  /// the page says the new certificate is used from the next start.
  std::function<void()> restart;
};

/// What became of a first-run setup (FwSetupFirstAccount).
struct FwSetupOutcome {
  bool ok = false;
  /// The code was wrong, as opposed to anything else being refused.
  bool wrong_code = false;
  /// Why not, for the setup page.
  std::string error;
};

/// Create the f firewall UI adapter.
auto NewFwUiAdapter(FwUiConfig cfg)
    -> std::unique_ptr<ui::ProductUiAdapter>;

/// The page `user`'s console starts on: their own choice, `/` when
/// they made none.
/// @param adapter An adapter NewFwUiAdapter made.
auto FwStartPage(const ui::ProductUiAdapter& adapter,
                 const std::string& user) -> std::string;

/// What the login and setup pages may show a caller who has not
/// logged in: `host`, `version` and `state_text`, one line that is
/// empty unless fd does not answer or a port is not filtered. No
/// address, no policy, no path.
/// @param adapter An adapter NewFwUiAdapter made.
auto FwLoginInfo(const ui::ProductUiAdapter& adapter) -> nlohmann::json;

/// Make the box's first console account: hash `password` here, and
/// hand `f-confd` the setup code, the name and the hash (`ui_setup`).
/// `f-confd` decides: it holds the code, compares it, writes the
/// accounts file and forgets the code. This process could do none of
/// it, and the password itself never leaves it.
/// @param adapter An adapter NewFwUiAdapter made.
auto FwSetupFirstAccount(ui::ProductUiAdapter& adapter,
                         const std::string& code, const std::string& user,
                         const std::string& password,
                         const std::string& from) -> FwSetupOutcome;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_UI_ADAPTER_H_
