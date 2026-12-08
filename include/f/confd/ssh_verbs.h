/// @file ssh_verbs.h
/// @brief SSH keys through f-confd: the one writer of the key store.
///
/// The console runs as `www-data` and may write nothing under
/// `/etc/f`, and an admin who came in over SSH is not root: both hand a
/// key to this daemon, which checks it (`f/ssh/pubkey.h`), keeps it
/// (`f/ssh/keystore.h`), says who did it in its log, and has the
/// accounts brought up to date (`f/ssh/accounts.h`, run as
/// `f-ssh-sync.service` because this daemon may not write
/// `/etc/passwd`).
///
/// Who may do what is the role the client vouches for, as for every
/// verb of this socket (only root and `f-control` reach it): an admin
/// any account's keys and root's list, an operator their own, a viewer
/// none. A key may only be added for a console account that is an
/// admin or an operator: a viewer has no SSH.
///
///  - `ssh_keys [<who>]`: the lists, and what the last account sync
///    found (`{managed, users: {name: [key]}, root: [key], accounts,
///    errors}`), as JSON.
///  - `ssh_key_add <who> <text>`: one key or several, one per line;
///    `<who>` is a console account or `root`. JSON: `{added, already,
///    sync}`.
///  - `ssh_key_delete <who> <fingerprint>`: refused when it would leave
///    nobody able to sign in (f/sysconfig/ssh.h `SshLockout`).
///
/// A private key is refused as one; neither it nor any key text is
/// ever written to the log.
#ifndef INCLUDE_F_CONFD_SSH_VERBS_H_
#define INCLUDE_F_CONFD_SSH_VERBS_H_

#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "einheit/cli/confd/runtime.h"
#include "f/ssh/accounts.h"
#include "f/sysconfig/features.h"
#include "f/sysconfig/ssh.h"

namespace f::confd {

inline constexpr const char* kSshKeysVerb = "ssh_keys";
inline constexpr const char* kSshKeyAddVerb = "ssh_key_add";
inline constexpr const char* kSshKeyDeleteVerb = "ssh_key_delete";

/// Where things are, and the outside world.
struct SshVerbDeps {
  std::string store_path = ::f::ssh::kKeyStorePath;
  std::string users_file = "/etc/f/ui-users";
  std::string system_config = "/etc/f/system.yaml";
  /// root's own `.ssh/authorized_keys`, counted as a way in for root.
  std::string root_authorized = "/root/.ssh/authorized_keys";
  /// The last account sync's report.
  std::string sync_report = "/var/lib/f/ssh/sync.json";
  sysconfig::FeaturePaths features;
  /// Run the account sync and wait for it. Returns why it failed, or
  /// nothing.
  std::function<std::optional<std::string>()> sync;
  /// Accounts in f-admin or f-operator with a password of their own.
  std::function<int()> password_accounts;
  /// One audit line (who, what), never a key's text.
  std::function<void(const std::string&)> log;
  /// When, for `added`. Unset: now.
  std::function<std::string()> now;
};

/// Who could sign in with `store`, `users` and the running settings.
auto AccessOf(const ::f::ssh::KeyStore& store,
              const std::vector<::f::ssh::ConsoleUser>& users,
              int root_file_keys, int password_accounts)
    -> sysconfig::SshAccess;

/// Count the keys in an authorized_keys file (lines that are not
/// blank or comments).
auto CountKeyLines(const std::string& path) -> int;

/// The three verbs. Thread-safe.
class SshVerbs {
 public:
  explicit SshVerbs(SshVerbDeps deps);

  auto KeysVerb() -> einheit::cli::confd::ProductVerb;
  auto AddVerb() -> einheit::cli::confd::ProductVerb;
  auto DeleteVerb() -> einheit::cli::confd::ProductVerb;

  /// Bring the accounts up to date now (when f-confd starts).
  auto Sync() -> std::optional<std::string>;

 private:
  auto Keys(const einheit::cli::protocol::Request& req)
      -> einheit::cli::protocol::Response;
  auto Add(const einheit::cli::protocol::Request& req)
      -> einheit::cli::protocol::Response;
  auto Delete(const einheit::cli::protocol::Request& req)
      -> einheit::cli::protocol::Response;
  /// Why `req`'s caller may not touch `who`'s list, or nothing.
  auto Denied(const einheit::cli::protocol::Request& req,
              const std::string& who) const -> std::optional<std::string>;
  auto FeatureOff() const -> std::optional<std::string>;
  auto SyncState() const -> nlohmann::json;

  SshVerbDeps deps_;
  std::mutex mu_;
};

}  // namespace f::confd

#endif  // INCLUDE_F_CONFD_SSH_VERBS_H_
