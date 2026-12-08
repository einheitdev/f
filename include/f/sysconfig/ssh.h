/// @file ssh.h
/// @brief sshd, when f runs it: the drop-in, its check, and who could
/// still sign in.
///
/// `ssh:` in system.yaml hands sshd to f. Its settings become one
/// generated drop-in, `/etc/ssh/sshd_config.d/10-f.conf`, written by
/// f-confd as part of an `apply system`, so a change of port, of
/// passwords or of root's login comes with the confirm window: a
/// change that cuts the session that made it is put back by itself.
/// Debian's sshd_config includes the directory first and sshd keeps
/// the first value it reads, so what this file says wins.
///
/// What the drop-in says, beside the settings:
///
///  - `AllowGroups root f-admin f-operator`: who may sign in at all.
///    The accounts f makes for console users are in one of the two
///    groups (`f/ssh/accounts.h`), and root is there for its
///    break-glass list. Every other account, the image's `operator`
///    included, is refused.
///  - The keys of those accounts are read from
///    `/etc/f/ssh/authorized_keys/<name>`, files f generates and only
///    root may write; root reads that file and its own
///    `.ssh/authorized_keys` (what provisioning put there).
///  - No X11, no agent forwarding, no tunnel devices, no forwarded
///    sockets for anybody; an operator forwards nothing.
///
/// The file is checked with `sshd -t` where it lies before sshd is
/// told: a drop-in sshd refuses is taken back, and the apply fails
/// with sshd's own words.
#ifndef INCLUDE_F_SYSCONFIG_SSH_H_
#define INCLUDE_F_SYSCONFIG_SSH_H_

#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "f/sysconfig/dnsmasq.h"
#include "f/sysconfig/model.h"
#include "f/sysconfig/service_module.h"

namespace f::sysconfig {

/// The groups that carry a role (einheit-cli's auth.cc reads the same
/// two names).
inline constexpr const char* kSshAdminGroup = "f-admin";
inline constexpr const char* kSshOperatorGroup = "f-operator";

/// The unit f starts, reloads and stops.
inline constexpr const char* kSshUnit = "ssh.service";

/// Whether passwords are accepted: what the document says, else off
/// once any account has a key and on while none has.
auto ResolvePassword(const SshService& ssh, bool any_key) -> bool;

/// The drop-in, before anything touches disk.
struct SshdPlan {
  /// The document has `ssh:`: f owns sshd.
  bool managed = false;
  /// ssh.service should run.
  bool enabled = false;
  /// The file, digest header included. Empty when not managed.
  std::string content;
  /// `PasswordAuthentication`, resolved.
  bool password = false;
};

/// Render the drop-in. Pure.
/// @param any_key Whether any account sshd would admit has a key.
/// @param authorized_dir Where f's authorized_keys files are.
auto PlanSshd(const SystemConfig& cfg, bool any_key,
              const std::string& authorized_dir =
                  "/etc/f/ssh/authorized_keys") -> SshdPlan;

/// Where the backend writes, and how it asks sshd.
struct SshdOptions {
  std::string conf_path = "/etc/ssh/sshd_config.d/10-f.conf";
  std::string authorized_dir = "/etc/f/ssh/authorized_keys";
  /// `sshd -t`, run with the drop-in in place. Empty: no check (a
  /// test, or a box without sshd, which is refused before this).
  std::function<std::pair<int, std::string>()> check;
  bool refuse_on_drift = true;
};

/// What an apply of the drop-in did.
struct SshdReport {
  bool changed = false;
  /// The file was taken away (the document no longer has `ssh:`).
  bool removed = false;
  SshdPlan plan;
};

/// generate -> write -> `sshd -t` -> keep, or put the old file back.
/// Reloading sshd is the caller's business.
auto ApplySshd(const SystemConfig& cfg, bool any_key,
               const SshdOptions& opts)
    -> std::expected<SshdReport, Error<BackendError>>;

/// sshd as a service module (f/sysconfig/service_module.h): section
/// `ssh:`, the drop-in as its artifact, `sshd -t` with the candidate in
/// place as its checker, and ssh.service, the distribution's unit, as
/// its unit. A change that does not touch `ssh:` neither checks nor
/// reloads sshd, and sshd's state does not decide it.
/// @param any_key Asked at render time: whether any account sshd would
///     admit has a key (what an unstated `password` resolves by).
auto SshModule(const SshdOptions& opts, std::function<bool()> any_key)
    -> ServiceModule;

/// Who could sign in under a document's settings, as far as f knows.
struct SshAccess {
  /// Keys on the lists of console accounts that sshd admits (admins
  /// and operators).
  int account_keys = 0;
  /// Keys on root's break-glass list, and in root's own
  /// `.ssh/authorized_keys`.
  int root_keys = 0;
  /// Accounts in f-admin or f-operator that have a password of their
  /// own (made by hand: f's accounts have none).
  int password_accounts = 0;
};

/// Why applying `ssh` would leave nobody able to sign in over SSH, or
/// nothing. A document that turns SSH off, or leaves it to the
/// system, is never refused here: the console is the way in then.
auto SshLockout(const SshService& ssh, const SshAccess& access)
    -> std::optional<std::string>;

}  // namespace f::sysconfig

#endif  // INCLUDE_F_SYSCONFIG_SSH_H_
