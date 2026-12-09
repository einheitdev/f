/// @file account_page.h
/// @brief My account and Settings, Access: what is the signed-in
/// user's own, apart from what is the box's. The judgement is here and
/// the handlers only fetch.
///
/// - **My account** (`/account`) is every signed-in user's: who they
///   are and what their role may do, their password (the
///   `console-users` feature), their SSH keys with the facts of where
///   those reach (an admin's and an operator's; a viewer has no SSH),
///   their preferences, and the terminals the console keeps for them.
///   Nothing on it is the box's to set.
/// - **Settings, Access** (`/settings/access`) is who may reach the box
///   and how: the console's accounts (an admin's, as `set ui user`, `no
///   ui user` and `show ui users` are at the CLI), the console's
///   certificate and where it listens, and the SSH server with
///   everybody's keys (adapters/fw/ssh_page.h).
///
/// The addresses that moved (`/settings/prefs`, `/settings/ssh`, the
/// anchors of the old Settings page) lead to where their content is
/// now: `MovedTo` for an address the server sees, `MovedAnchors` for
/// a fragment only the page does.
#ifndef INCLUDE_ADAPTERS_FW_ACCOUNT_PAGE_H_
#define INCLUDE_ADAPTERS_FW_ACCOUNT_PAGE_H_

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace einheit::adapters::fw {

/// What My account is built from.
struct AccountInput {
  std::string user;
  /// `admin`, `operator` or `viewer`.
  std::string role;
  /// The `console-users` feature is on: a password is changed here.
  bool password = true;
  /// SshView's answer for this user (adapters/fw/ssh_page.h).
  nlohmann::json ssh = nlohmann::json::object();
  /// The console's terminal is on for this user.
  bool terminals = false;
  /// TerminalSessions::List(user).
  nlohmann::json terminal_list = nlohmann::json::array();
  /// Wall clock, seconds.
  std::int64_t now_s = 0;
  /// How long a browser's session lasts unused, and at most.
  int session_idle_min = 15;
  int session_max_h = 12;
};

/// `{who: [{k, v, word?, state?, more?}], password: {shown, min},
/// session: {idle_min, max_h},
/// ssh: {..., reach: {shown, port, zones, text}}, terminals: {shown,
/// rows: [{id, short, started, age, idle, open, attached, why}]}}`.
auto AccountView(const AccountInput& in) -> nlohmann::json;

/// Where the console listens, as einheit-f-ui decided at its start.
struct ConsoleListenInfo {
  std::string address;
  int port = 0;
  /// `management` (by the policy) or `fixed` (an address was given).
  std::string how;
  /// The zone and interface of the address; empty for loopback.
  std::string zone;
  std::string interface;
  /// One sentence on why.
  std::string why;
  /// TLS is served.
  bool tls = false;
};

/// What Settings, Access is built from.
struct AccessInput {
  std::string user;
  std::string role;
  /// The `console-users` feature is on.
  bool users_feature = true;
  /// f-confd's `ui_accounts` answer (`{users: [{user, role}]}`), or
  /// null when it did not answer.
  nlohmann::json users;
  /// Why it did not.
  std::string users_error;
  ConsoleListenInfo listen;
};

/// `{users: {shown, may_set, rows: [{name, role, you, last_admin}],
/// error, roles}, listen: {shown, address, port, url, how, zone,
/// interface, why, loopback}}`.
auto AccessView(const AccessInput& in) -> nlohmann::json;

/// One change to the console's accounts, as f-confd is asked for it.
struct ConsoleUserEdit {
  /// `ui_account_set`, `ui_account_delete` or `ui_password`.
  std::string verb;
  std::string name;
  /// For `ui_account_set`.
  std::string role;
  /// A password to hash and send; empty keeps the account's.
  std::string password;
  /// What it does, for the record: "created", "role", "password",
  /// "removed".
  std::string what;
};

/// The edit a Settings, Access form asks for, or why it is refused.
/// @param form `{op: add|role|password|delete, name, role, password,
///   again}`.
/// @param me The admin asking. Their own account is changed under My
///   account or by another admin, never removed or demoted here.
/// @param users f-confd's `ui_accounts` answer.
auto ConsoleUserEditOf(const nlohmann::json& form, const std::string& me,
                       const nlohmann::json& users)
    -> std::expected<ConsoleUserEdit, std::string>;

/// A new password for one's own account, as My account asks: why the
/// form is refused before anything is checked against the account, or
/// nothing.
/// @param form `{current, password, again}`.
auto PasswordFormRefusal(const nlohmann::json& form)
    -> std::optional<std::string>;

/// Where a page address of the console that moved is now, or nothing.
auto MovedTo(std::string_view path) -> std::optional<std::string>;

/// The old Settings page's fragments and where their content is now:
/// `{anchor: "/path#anchor"}`. A key ending in `*` is a prefix.
auto MovedAnchors() -> const nlohmann::json&;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_ACCOUNT_PAGE_H_
