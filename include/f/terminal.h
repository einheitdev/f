/// @file terminal.h
/// @brief f-terminal: `einheit-f` on a pseudo-terminal for the web
/// console, acting for the console's user and nobody else.
///
/// The console runs as www-data under a read-only root, and the CLI
/// makes most of its changes by writing /etc/f and /var/lib/f/policy
/// itself; the CLI also takes its role from the OS (root, f-admin,
/// f-operator), and www-data is none of those. So the console cannot
/// run `einheit-f` itself. f-terminal does it for the console, as
/// root, and hands the console the terminal:
///
///  1. The console connects to `/run/f/terminal.sock` (systemd's
///     f-terminal.socket: `0660 root:f-control`, one f-terminal per
///     connection) and sends one line, `{"user", "role", "cols",
///     "rows", "from"}`.
///  2. f-terminal believes that line only from the console: the peer's
///     uid (SO_PEERCRED, the kernel's word) must be the console's
///     account (www-data) or root. The group alone is not enough: a
///     person added to f-control is not the console.
///  3. The user must be an account of the console (`/etc/f/ui-users`)
///     whose role is at least the one asked for, and that role must be
///     operator or admin. A viewer has no terminal. The `web-terminal`
///     feature must be on.
///  4. f-terminal opens a pseudo-terminal with suspend and quit turned
///     off (no Ctrl-Z to strand the CLI, no Ctrl-\\ to dump its core;
///     a CLI that stops itself, as its line editor does on Ctrl-Z, is
///     continued at once),
///     and starts `einheit-f --locked` on it as root in a session of
///     its own, with an environment it writes itself: `EINHEIT_USER`
///     (which the CLI honours only for root) is the user,
///     `EINHEIT_ROLE` (which may only lower root's admin) is the role,
///     `HOME=/nonexistent`. Nothing of the request reaches the argument
///     vector.
///  5. It answers one line, `{"ok": true, "pid": N}`, with the
///     terminal's master side attached (SCM_RIGHTS), keeps the
///     connection open while the CLI runs, and ends the CLI when the
///     connection closes, after its longest time, or never earlier.
///     Every session is logged with who, from where, and how long.
///
/// So a change made in the terminal is recorded as a CLI change by
/// that person: fd's pending change says `who: <user>, from: cli`,
/// f-confd's commit records `<user>` as its author.

#ifndef INCLUDE_F_TERMINAL_H_
#define INCLUDE_F_TERMINAL_H_

#include <sys/types.h>

#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "f/sysconfig/features.h"

namespace f::terminal {

/// The socket the console asks on.
inline constexpr const char* kSocketPath = "/run/f/terminal.sock";

/// What f-terminal runs and checks against.
struct TerminalConfig {
  /// The program, a full path.
  std::string cli = "/usr/bin/einheit-f";
  /// Its arguments after the program's name.
  std::vector<std::string> cli_args = {"--locked"};
  /// The console's accounts.
  std::string users_file = "/etc/f/ui-users";
  /// The account the console runs as: the only one, besides root,
  /// whose request is believed.
  std::string console_user = "www-data";
  /// The feature switches (`web-terminal`).
  ::f::sysconfig::FeaturePaths features;
  /// A session's longest life, seconds.
  int most_seconds = 8 * 3600;
};

/// What the console asks for.
struct TerminalAsk {
  std::string user;
  /// `admin` or `operator`.
  std::string role;
  int cols = 80;
  int rows = 24;
  /// The address the console's user came from, for the log.
  std::string from;
};

/// One request line read strictly: a JSON object with a user name of
/// `[a-z_][a-z0-9_.-]{0,31}`, a role of `admin` or `operator`, a
/// width of 20 to 500 and a height of 5 to 300 (absent: 80 by 24), and
/// an address it came from (printable, at most 64).
auto ParseAsk(std::string_view line)
    -> std::expected<TerminalAsk, std::string>;

/// Whether a peer may ask at all: root, or the console's account.
/// @param peer_uid The kernel's word for the peer (SO_PEERCRED).
/// @param console_uid The console account's uid, or -1 when there is
///     no such account.
auto PeerMayAsk(uid_t peer_uid, long long console_uid) -> bool;

/// Whether an account's role covers the asked one, and why not:
/// `admin` covers both, `operator` covers operator, `viewer` neither.
/// @param account_role The role the account file gives the user, or
///     empty for no such account.
auto RoleRefusal(std::string_view asked, std::string_view account_role)
    -> std::optional<std::string>;

/// The role the account file gives `user`, or empty.
/// @param users_text The file's text (`name:role:hash` lines).
auto AccountRole(std::string_view users_text, std::string_view user)
    -> std::string;

/// The CLI's environment: written here, nothing inherited.
auto ChildEnvironment(const TerminalAsk& ask) -> std::vector<std::string>;

/// The CLI's argument vector.
auto ChildArgv(const TerminalConfig& cfg) -> std::vector<std::string>;

/// Serve one connection from the console, on `conn`, to its end:
/// check, start the CLI, hand over the terminal, wait. `log` is told
/// each line for the journal.
/// @returns 0, or 1 when the request was refused or the CLI could not
///     start.
auto Serve(int conn, const TerminalConfig& cfg,
           const std::function<void(const std::string&)>& log) -> int;

/// The console's side: ask f-terminal at `socket_path` for a session.
struct Opened {
  /// The connection; closing it ends the session.
  int conn = -1;
  /// The terminal's master side.
  int master = -1;
  /// The CLI's process id.
  long long pid = 0;
};

/// Connect, ask, and receive the terminal.
auto Open(const std::string& socket_path, const TerminalAsk& ask)
    -> std::expected<Opened, std::string>;

}  // namespace f::terminal

#endif  // INCLUDE_F_TERMINAL_H_
