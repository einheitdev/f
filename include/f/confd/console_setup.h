/// @file console_setup.h
/// @brief What f-confd holds for the web console: the one-time setup
/// code that creates its first account, and its TLS certificate.
///
/// The console runs as `www-data` and may write nothing under `/etc/f`,
/// so the two things a first run has to put there are put there by
/// this daemon, which decides for itself whether to:
///
///  - **The first account.** While `/etc/f/ui-users` holds no account
///    the console serves one page, and that page must not be an open
///    door: whoever reaches it first would own the firewall. So this
///    daemon makes a setup code when it starts on a box with no
///    account, keeps it in a file only root reads, and creates the
///    first admin for a client that names the code (`ui_setup`). The
///    box shows the code on its local console and `einheit-f show
///    setup-code` shows it to root. It is compared in constant time,
///    works once (the file is removed with the account's creation),
///    and after a few wrong tries nothing is accepted for a while.
///    Once an account exists the verb refuses whatever it is told.
///  - **The certificate.** A self-signed one is made at the first
///    start, so the console never speaks plain HTTP on a network; its
///    SHA-256 fingerprint is what the local console and `show
///    setup-code` print, for the user to hold against what the browser
///    shows. `ui_tls_install` replaces it with the user's own
///    certificate and key, after checking that both parse, belong
///    together and have not expired.
///
/// Once the box has accounts, the console's Settings, Access and My
/// account change them through four more verbs, the console's way to
/// what `einheit-f set ui user`, `no ui user` and `show ui users` do as
/// root. Who may is the role the client vouches for, as for every verb
/// of this socket:
///
///  - `ui_accounts`: the accounts and their roles, as JSON. An admin's.
///  - `ui_account_set <name> <role> <hash|->`: make an account, or change
///    one's role and, with a hash, its password; `-` keeps the password
///    of an account that exists. An admin's.
///  - `ui_account_delete <name>`: remove an account. An admin's.
///  - `ui_password <name> <hash>`: a new password for the caller's own
///    account, or for anybody's when the caller is an admin.
///
/// None of them leaves the box without an admin, and none works while
/// the `console-users` feature is off. A new hash ends the account's
/// open sessions (the console's sessions carry a tag of the hash).
///
/// What a client can make this write is two fixed sets of files and
/// nothing else: no request carries a path. The clock, the random
/// bytes and the group are handed in, so all of it runs in a test.
#ifndef INCLUDE_F_CONFD_CONSOLE_SETUP_H_
#define INCLUDE_F_CONFD_CONSOLE_SETUP_H_

#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "einheit/cli/confd/runtime.h"
#include "einheit/ui/auth/user_store.h"

namespace f::confd {

/// The verbs' names on the wire.
inline constexpr const char* kUiSetupVerb = "ui_setup";
inline constexpr const char* kUiTlsInstallVerb = "ui_tls_install";
inline constexpr const char* kUiConsoleStatusVerb = "ui_console_status";
inline constexpr const char* kUiUsersVerb = "ui_accounts";
inline constexpr const char* kUiUserSetVerb = "ui_account_set";
inline constexpr const char* kUiUserDeleteVerb = "ui_account_delete";
inline constexpr const char* kUiPasswordVerb = "ui_password";

/// The most a certificate chain or a key may be, in bytes.
inline constexpr std::size_t kMaxPemBytes = 64 * 1024;

/// Wrong codes tolerated before nothing is accepted for a while.
inline constexpr int kSetupTries = 5;
inline constexpr std::int64_t kSetupLockoutS = 15 * 60;

/// Where things are.
struct ConsolePaths {
  /// The console's accounts.
  std::string users_file = "/etc/f/ui-users";
  /// The setup code. Mode 0600, root's.
  std::string code_file = "/var/lib/f/confd/ui-setup-code";
  /// `console.crt` (0644), `console.key` (0640, the console's group),
  /// `console.fingerprint` and `console.origin` (`self-signed` or
  /// `installed`).
  std::string tls_dir = "/etc/f/tls";
};

/// The outside world.
struct ConsoleDeps {
  /// Wall clock, seconds.
  std::function<std::int64_t()> now_s;
  /// `n` random bytes. Unset: the kernel's (getrandom).
  std::function<std::string(std::size_t n)> random;
  /// The group that may read the key and the accounts file (the
  /// console's), or nothing when the box has none: the files are then
  /// root's alone.
  std::optional<gid_t> group;
  /// This box's name, for the certificate's subject.
  std::string hostname = "f";
  /// Why the `console-users` feature is off, or nothing when it is on.
  /// Unset: on.
  std::function<std::optional<std::string>()> users_off;
};

/// A certificate, described.
struct CertInfo {
  /// SHA-256 over the DER, as `AB:CD:...`.
  std::string fingerprint;
  std::string subject;
  /// Seconds since the epoch.
  std::int64_t not_after = 0;
};

/// Make a P-256 key and a self-signed certificate for `hostname`,
/// valid from now for ten years, both as PEM.
auto MakeSelfSigned(const std::string& hostname, std::int64_t now_s)
    -> std::expected<std::pair<std::string, std::string>, std::string>;

/// Read the first certificate of a PEM text.
auto DescribeCert(std::string_view cert_pem)
    -> std::expected<CertInfo, std::string>;

/// Why `cert_pem` and `key_pem` cannot serve the console, or nothing:
/// too large, not PEM, a key that needs a passphrase, a key that is
/// not the certificate's, a certificate that has expired.
auto CheckCertAndKey(std::string_view cert_pem, std::string_view key_pem,
                     std::int64_t now_s) -> std::optional<std::string>;

/// A setup code as it is written and shown: twenty characters of an
/// alphabet with no look-alikes, in four groups (`K7QF9-M2XWT-...`),
/// from 100 random bits.
auto FormatSetupCode(std::string_view random_bytes) -> std::string;

/// A code as typed, made comparable: upper case, without spaces and
/// dashes.
auto NormalizeSetupCode(std::string_view typed) -> std::string;

/// The setup code and the certificate. Thread-safe.
class ConsoleSetup {
 public:
  ConsoleSetup(ConsolePaths paths, ConsoleDeps deps);

  /// Called when the daemon starts: make the certificate when there
  /// is none, make a setup code when there is no account and no code,
  /// and remove a code left over on a box that has an account. Never
  /// replaces a certificate or a code that exists.
  /// @returns One line per thing done or failed, for the log. No line
  ///   holds the code.
  auto Prepare() -> std::vector<std::string>;

  /// Whether no account exists yet.
  auto SetupPending() const -> bool;

  /// `ui_setup <code> <name> <argon2id hash>`: create the first admin.
  auto SetupVerb() -> einheit::cli::confd::ProductVerb;

  /// `ui_tls_install <certificate PEM> <key PEM>`: replace the
  /// console's certificate. Answers `fingerprint=...`.
  auto TlsInstallVerb() -> einheit::cli::confd::ProductVerb;

  /// `ui_console_status`: `setup_pending=yes|no`, `tls_origin=...`,
  /// `tls_fingerprint=...`, `tls_not_after=<epoch>`. Never the code.
  auto StatusVerb() -> einheit::cli::confd::ProductVerb;

  /// `ui_accounts`: `{"users": [{"user", "role"}]}`.
  auto UsersVerb() -> einheit::cli::confd::ProductVerb;

  /// `ui_account_set <name> <role> <hash|->`: `{"user", "role",
  /// "action": "created"|"changed"}`.
  auto UserSetVerb() -> einheit::cli::confd::ProductVerb;

  /// `ui_account_delete <name>`: `{"user", "action": "removed"}`.
  auto UserDeleteVerb() -> einheit::cli::confd::ProductVerb;

  /// `ui_password <name> <hash>`: `{"user", "action": "password"}`.
  auto PasswordVerb() -> einheit::cli::confd::ProductVerb;

 private:
  auto Users(const einheit::cli::protocol::Request& req)
      -> einheit::cli::protocol::Response;
  auto UserSet(const einheit::cli::protocol::Request& req)
      -> einheit::cli::protocol::Response;
  auto UserDelete(const einheit::cli::protocol::Request& req)
      -> einheit::cli::protocol::Response;
  auto Password(const einheit::cli::protocol::Request& req)
      -> einheit::cli::protocol::Response;
  /// Why the accounts may not be listed or changed by `req`'s caller
  /// now, or nothing.
  auto UsersRefused(const einheit::cli::protocol::Request& req,
                    bool admin_only) const
      -> std::optional<einheit::cli::protocol::Response>;
  /// Write `users` back, as the setup verb does.
  auto WriteUsers(const std::vector<einheit::ui::auth::UserRecord>& users)
      -> std::optional<einheit::cli::protocol::Response>;
  auto Setup(const einheit::cli::protocol::Request& req)
      -> einheit::cli::protocol::Response;
  auto TlsInstall(const einheit::cli::protocol::Request& req)
      -> einheit::cli::protocol::Response;
  auto InstallPair(const std::string& cert, const std::string& key,
                   const std::string& origin)
      -> std::expected<CertInfo, std::string>;

  ConsolePaths paths_;
  ConsoleDeps deps_;
  mutable std::mutex mu_;
  int failures_ = 0;
  std::int64_t locked_until_s_ = 0;
};

}  // namespace f::confd

#endif  // INCLUDE_F_CONFD_CONSOLE_SETUP_H_
