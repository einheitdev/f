/// @file ssh_page.h
/// @brief What the console shows of SSH: My account, SSH keys and
/// Settings, Access, SSH. The judgement is here and the handlers only
/// fetch.
///
/// - **My account, SSH keys** is an admin's and an operator's: their
///   own keys, added by pasting a public key or choosing its file, and
///   removed one by one. A viewer has no SSH and sees neither section.
/// - **Settings, Access, SSH** is sshd as f runs it: an admin changes it (an
///   edit of the system candidate, applied from Network, Change with
///   the confirm window), an operator reads it. Beside it the zones
///   the policy admits the port on (admitting another is a rule, made
///   in Policy, Rules), the box's host key fingerprints, everybody's
///   keys (an admin may take any away) and root's break-glass list.
///
/// Nothing here opens a port: the policy does, and the page says which
/// rule would.
#ifndef INCLUDE_ADAPTERS_FW_SSH_PAGE_H_
#define INCLUDE_ADAPTERS_FW_SSH_PAGE_H_

#include <expected>
#include <string>

#include <nlohmann/json.hpp>

namespace einheit::adapters::fw {

/// What the page is built from.
struct SshViewInput {
  std::string user;
  /// `admin`, `operator` or `viewer`.
  std::string role;
  /// The `ssh` feature is on.
  bool feature = true;
  /// system.yaml as it runs, and this user's candidate of it.
  std::string running;
  std::string candidate;
  /// The policy as loaded, to say where the port is admitted.
  std::string policy;
  /// f-confd's `ssh_keys` answer; null when it did not answer.
  nlohmann::json keys;
  /// Why f-confd did not answer, when it did not.
  std::string keys_error;
  /// `[{family, type, bits, fingerprint}]`.
  nlohmann::json host_keys = nlohmann::json::array();
  /// ssh.service's ActiveState.
  std::string service;
};

/// `{shown, may_set, account: {...}, service: {...}, zones, host_keys,
/// everyone, root, ...}`; `shown` false for a viewer and with the
/// feature off.
auto SshView(const SshViewInput& in) -> nlohmann::json;

/// The edit of the system candidate the SSH form asks for, as
/// `EditSystem` takes it, or why it is refused. Only what differs from
/// `candidate` is in it.
/// @param form `{enabled, port, password, root_login}` or `{op:
///   "release"}`.
auto SshEditOf(const nlohmann::json& form, const std::string& candidate,
               const std::string& policy)
    -> std::expected<nlohmann::json, std::string>;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_SSH_PAGE_H_
