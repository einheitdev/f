/// @file login_shell.h
/// @brief einheit-f as a login shell: what sshd hands it.
///
/// The OS account f keeps for a console user with an SSH key has
/// einheit-f as its shell (`f/ssh/accounts.h`). sshd starts a session
/// as `-einheit-f` (a login shell), and a command given on the ssh
/// command line as `einheit-f -c "<command>"`. So `ssh ana@box show
/// status` and `ssh ana@box einheit-f show status` both run one CLI
/// command, and anything else (`scp`, `sftp-server`, a shell's
/// builtins) is a command the CLI does not have.
///
/// A login session of anybody but an admin is `--locked`: no pager and
/// no escape to a shell, because a pager runs commands and the role
/// gate is the CLI's own.
#ifndef INCLUDE_ADAPTERS_FW_LOGIN_SHELL_H_
#define INCLUDE_ADAPTERS_FW_LOGIN_SHELL_H_

#include <string>
#include <string_view>
#include <vector>

namespace einheit::adapters::fw {

/// Words of a command line as a POSIX shell splits them: blanks
/// separate, '...' and "..." quote, a backslash escapes the next
/// character (inside "..." only before " and \).
/// @returns The words, or an error for an unclosed quote.
auto SplitCommandLine(std::string_view line, std::string* error)
    -> std::vector<std::string>;

/// What einheit-f was started as.
struct LoginShellArgs {
  /// The arguments to parse, argv[0] first.
  std::vector<std::string> args;
  /// Started by sshd or login: argv[0] begins with '-', or `-c`.
  bool login = false;
  /// Why the command line could not be read; empty when it could.
  std::string error;
};

/// Turn `-einheit-f` and `einheit-f -c "<command>"` into an ordinary
/// command line; any other is passed on as it is.
auto ReadLoginShellArgs(const std::vector<std::string>& argv)
    -> LoginShellArgs;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_LOGIN_SHELL_H_
