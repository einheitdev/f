/// @file accounts.h
/// @brief A console user's SSH access: an OS account of the same name,
/// with the console role, kept by f.
///
/// **The model.** SSH access follows the console account. A console
/// user who is an admin or an operator and has at least one key on
/// their list has an OS account of the same name:
///
///  - in the group `f-admin` or `f-operator` by their console role
///    (their primary group, so the role is one fact) and in
///    `f-control`, which reaches fd's and f-confd's sockets: that is
///    how einheit-cli gives the CLI its role (`auth.cc`,
///    `RoleFromSystem`);
///  - with no password (`*`: never a password, not a locked account);
///  - with `einheit-f` as its login shell: an SSH session is the CLI
///    with the user's role, `ssh <user>@<box> show status` runs one
///    command, and an admin's `shell` is the CLI's own audited
///    escape (an operator's session is `--locked`: no pager, no escape);
///  - whose keys are `/etc/f/ssh/authorized_keys/<name>`, generated
///    from the key store, root's file, 0644, each key under a comment
///    line saying its fingerprint, when it was added and by whom.
///
/// A viewer has no SSH; a user with no key has no account. Taking a
/// user's last key away, demoting them to viewer or deleting them
/// removes the account and ends its sessions; demoting an admin to
/// operator changes the group and ends its sessions, so no session
/// keeps a role its user no longer has. f only ever touches accounts
/// it made (the registry, `/var/lib/f/ssh/accounts.json`): a console
/// user whose name an existing account already has (the image's
/// `operator`, `root`, a system account) gets no SSH, and the report
/// says why.
///
/// root's break-glass list is written to
/// `/etc/f/ssh/authorized_keys/root`.
///
/// None of this runs while f does not manage sshd (`ssh:` absent or
/// `enabled: off`, or the `ssh` feature off): the accounts f made are
/// removed then, because sshd would not read their keys anyway.
#ifndef INCLUDE_F_SSH_ACCOUNTS_H_
#define INCLUDE_F_SSH_ACCOUNTS_H_

#include <functional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/ssh/keystore.h"

namespace f::ssh {

/// A console account as far as SSH goes.
struct ConsoleUser {
  std::string name;
  /// `admin`, `operator` or `viewer`.
  std::string role;
};

/// An OS account, as the system has it now.
struct OsUser {
  bool exists = false;
  /// The primary group's name.
  std::string group;
  /// Supplementary groups.
  std::vector<std::string> groups;
  std::string shell;
  std::string gecos;
};

/// The system, behind one seam.
struct AccountOps {
  std::function<OsUser(const std::string& name)> observe;
  /// Run a command (`useradd`, `usermod`, `userdel`, `groupadd`,
  /// `pkill`). Returns (exit code, output).
  std::function<std::pair<int, std::string>(
      const std::vector<std::string>& argv)>
      run;
  std::function<bool(const std::string& group)> group_exists;
};

/// getpwnam / getgrnam and the shadow tools.
auto RealAccountOps() -> AccountOps;

/// What the sync is given.
struct SyncInputs {
  /// f manages sshd and it is on.
  bool managed = false;
  /// Why not, for the report.
  std::string why_not;
  std::vector<ConsoleUser> users;
  KeyStore store;
};

/// Where things are.
struct SyncOptions {
  std::string authorized_dir = kAuthorizedDir;
  std::string registry_path = "/var/lib/f/ssh/accounts.json";
  std::string shell = "/usr/bin/einheit-f";
  std::string home_base = "/home";
  std::string control_group = "f-control";
  AccountOps ops;
};

/// One console user, after the sync.
struct AccountState {
  std::string name;
  std::string role;
  int keys = 0;
  /// `active` (signs in with a key), `no-keys`, `viewer`, `refused`,
  /// `unmanaged` (f does not run sshd), `error`.
  std::string state;
  /// Why, when it is not `active`.
  std::string detail;
};

/// What the sync did.
struct SyncReport {
  bool managed = false;
  std::vector<AccountState> accounts;
  /// One line per thing changed, for the log.
  std::vector<std::string> done;
  /// One line per thing that failed.
  std::vector<std::string> errors;
  int root_keys = 0;

  auto Ok() const -> bool { return errors.empty(); }
  auto ToJson() const -> nlohmann::json;
};

/// The `authorized_keys` text for one list. Every key under a comment
/// line naming its fingerprint, when and by whom it was added. An
/// operator's keys carry `restrict,pty`: a terminal, and nothing
/// forwarded, whatever sshd_config says.
auto RenderAuthorizedKeys(const std::string& name, const std::string& role,
                          const std::vector<StoredKey>& keys)
    -> std::string;

/// The OS account a console user needs, or why they get none. Pure.
/// @returns (`role` group or "" for none, reason when none).
auto WantedGroup(const ConsoleUser& user, const KeyStore& store,
                 bool managed) -> std::pair<std::string, std::string>;

/// Bring the OS accounts and authorized_keys files into the state the
/// inputs imply. Never touches an account f did not make.
auto SyncAccounts(const SyncInputs& in, const SyncOptions& opts)
    -> SyncReport;

/// The console accounts (name and role) of the web console's users
/// file, or none when it cannot be read.
auto LoadConsoleUsers(const std::string& users_file)
    -> std::vector<ConsoleUser>;

/// Accounts in `f-admin` or `f-operator` with a password of their own
/// in /etc/shadow (made by hand: f's accounts have none). 0 when the
/// shadow file cannot be read.
auto CountPasswordAccounts() -> int;

/// Names in the registry.
auto LoadRegistry(const std::string& path) -> std::set<std::string>;

}  // namespace f::ssh

#endif  // INCLUDE_F_SSH_ACCOUNTS_H_
