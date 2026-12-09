/// @file account_page.cc
/// @brief My account and Settings, Access. See account_page.h.

#include "adapters/fw/account_page.h"

#include <algorithm>
#include <cctype>
#include <format>
#include <utility>

#include "adapters/fw/console.h"
#include "einheit/ui/auth/password.h"
#include "einheit/ui/auth/user_store.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace auth = ::einheit::ui::auth;

auto Row(std::string k, std::string v) -> json {
  return {{"k", std::move(k)}, {"v", std::move(v)}};
}

/// What a role may do, in a few words and in a sentence.
auto MayOf(const std::string& role) -> std::pair<std::string, std::string> {
  if (role == "admin") {
    return {"everything",
            "the policy and the system configuration, each through its "
            "review and confirm window, and the box's settings: who may "
            "sign in, the change rules, SSH, updates and backups"};
  }
  if (role == "operator") {
    return {"the policy and the system",
            "the policy and the system configuration, each through its "
            "review and confirm window, and your own SSH keys; the box's "
            "settings are an admin's"};
  }
  return {"nothing",
          "nothing: a viewer looks at every page an operator sees and "
          "changes none of it"};
}

/// Where the user's SSH keys reach, from what SshView found.
auto ReachOf(const json& ssh, const std::string& user,
             const std::string& role) -> json {
  json out = {{"shown", ssh.value("shown", false)}};
  if (!out["shown"].get<bool>()) return out;
  const auto service = ssh.value("service", json::object());
  const int port = service.value("port", 22);
  json zones = json::array();
  for (const auto& z : ssh.value("zones", json::array())) {
    if (z.value("admits", false)) zones.push_back(z.value("zone", ""));
  }
  out["port"] = port;
  out["zones"] = zones;
  out["managed"] = ssh.value("managed", false);
  out["as"] = std::format("{}, into einheit-f as {}", user, role);
  if (!ssh.value("managed", false)) {
    out["text"] = "This box does not run SSH with f now: your keys are "
                  "kept, and let you in once it does.";
  } else if (zones.empty()) {
    out["text"] = std::format(
        "The policy admits TCP {} on no zone: SSH is reached from "
        "nowhere.",
        port);
  } else {
    std::string names;
    for (const auto& z : zones) {
      names += (names.empty() ? "" : ", ") + z.get<std::string>();
    }
    out["text"] = std::format("TCP {} from {}.", port, names);
  }
  return out;
}

auto ShortId(const std::string& id) -> std::string {
  return id.size() > 8 ? id.substr(0, 8) : id;
}

auto Word(const json& form, const char* key) -> std::string {
  if (!form.is_object() || !form.contains(key)) return {};
  const auto& v = form[key];
  return v.is_string() ? v.get<std::string>() : std::string();
}

auto Trimmed(std::string s) -> std::string {
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.pop_back();
  std::size_t at = 0;
  while (at < s.size() && (s[at] == ' ' || s[at] == '\t')) ++at;
  return s.substr(at);
}

auto RoleOf(const json& users, const std::string& name)
    -> std::optional<std::string> {
  for (const auto& u : users.value("users", json::array())) {
    if (u.value("user", std::string()) == name) {
      return u.value("role", std::string());
    }
  }
  return std::nullopt;
}

/// Why `password` and `again` cannot be a new password, or nothing.
auto NewPasswordRefusal(const std::string& password, const std::string& again)
    -> std::optional<std::string> {
  if (password.size() < auth::kMinPasswordLength) {
    return std::format("a password is {} characters or more",
                       auth::kMinPasswordLength);
  }
  if (password.size() > auth::kMaxPasswordLength) {
    return std::format("a password is {} characters at most",
                       auth::kMaxPasswordLength);
  }
  if (password != again) return "the two passwords are not the same";
  return std::nullopt;
}

}  // namespace

auto AccountView(const AccountInput& in) -> json {
  json out;
  const auto [may, may_more] = MayOf(in.role);
  json who = json::array();
  who.push_back(Row("User", in.user));
  auto role = Row("Role", "");
  role["word"] = in.role;
  role["state"] = "info";
  who.push_back(role);
  auto changes = Row("May change", may);
  changes["more"] = may_more;
  who.push_back(changes);
  out["who"] = who;
  out["user"] = in.user;
  out["role"] = in.role;
  out["password"] = {{"shown", in.password},
                     {"min", auth::kMinPasswordLength}};
  out["session"] = {{"idle_min", in.session_idle_min},
                    {"max_h", in.session_max_h}};

  auto ssh = in.ssh.is_object() ? in.ssh : json::object();
  ssh["reach"] = ReachOf(ssh, in.user, in.role);
  out["ssh"] = ssh;

  json rows = json::array();
  if (in.terminals && in.terminal_list.is_array()) {
    for (const auto& t : in.terminal_list) {
      const auto started = t.value("started", std::int64_t{0});
      const bool open = t.value("open", false);
      rows.push_back(
          {{"id", t.value("id", std::string())},
           {"short", ShortId(t.value("id", std::string()))},
           {"started", started},
           {"age", FormatAge(in.now_s - started)},
           {"idle", FormatDuration(t.value("idle_s", std::int64_t{0}))},
           {"open", open},
           {"attached", t.value("attached", 0)},
           {"why", t.value("why", std::string())}});
    }
  }
  out["terminals"] = {{"shown", in.terminals}, {"rows", rows}};
  return out;
}

auto AccessView(const AccessInput& in) -> json {
  json out;
  const bool admin = in.role == "admin";
  json users = {{"shown", in.users_feature && admin},
                {"may_set", admin},
                {"min", auth::kMinPasswordLength},
                {"error", in.users_error},
                {"roles", json::array({"admin", "operator", "viewer"})},
                {"rows", json::array()}};
  if (in.users.is_object()) {
    const auto& list = in.users.value("users", json::array());
    const auto admins = std::count_if(
        list.begin(), list.end(), [](const json& u) {
          return u.value("role", std::string()) == "admin";
        });
    for (const auto& u : list) {
      const auto name = u.value("user", std::string());
      const auto role = u.value("role", std::string());
      users["rows"].push_back(
          {{"name", name},
           {"role", role},
           {"you", name == in.user},
           {"last_admin", role == "admin" && admins == 1}});
    }
  }
  out["users"] = users;

  const auto& l = in.listen;
  json listen = {{"shown", !l.address.empty()}};
  if (!l.address.empty()) {
    const bool loopback =
        l.address.starts_with("127.") || l.address == "::1";
    const bool v6 = l.address.find(':') != std::string::npos;
    const auto host = v6 ? "[" + l.address + "]" : l.address;
    const bool usual = (l.tls && l.port == 443) || (!l.tls && l.port == 80);
    listen["address"] = l.address;
    listen["port"] = l.port;
    listen["url"] = std::format("{}://{}{}/", l.tls ? "https" : "http", host,
                                usual ? std::string()
                                      : ":" + std::to_string(l.port));
    listen["how"] = l.how == "management" ? "by the policy" : "as given";
    listen["zone"] = l.zone;
    listen["interface"] = l.interface;
    // A sentence, whatever einheit-f-ui said.
    auto why = l.why;
    if (!why.empty()) why[0] = static_cast<char>(std::toupper(why[0]));
    if (!why.empty() && why.back() != '.') why += '.';
    listen["why"] = why;
    listen["loopback"] = loopback;
    listen["tls"] = l.tls;
  }
  out["listen"] = listen;
  return out;
}

auto ConsoleUserEditOf(const json& form, const std::string& me,
                       const json& users)
    -> std::expected<ConsoleUserEdit, std::string> {
  const auto op = Word(form, "op");
  const auto name = Trimmed(Word(form, "name"));
  if (op != "add" && op != "role" && op != "password" && op != "delete") {
    return std::unexpected("add an account, or change or remove one?");
  }
  if (name.empty()) return std::unexpected("name the account");
  const auto had = RoleOf(users, name);
  ConsoleUserEdit edit;
  edit.name = name;
  if (op == "add") {
    if (!auth::ValidUserName(name)) {
      return std::unexpected(
          "a name is 1 to 32 of a-z, 0-9, `_`, `.` and `-`, starting with "
          "a letter or `_`");
    }
    if (had) {
      return std::unexpected(std::format(
          "there is an account {} already: change its role or its "
          "password instead",
          name));
    }
    const auto role = Word(form, "role");
    if (!auth::ParseRoleName(role)) {
      return std::unexpected("a role is admin, operator or viewer");
    }
    const auto password = Word(form, "password");
    if (auto no = NewPasswordRefusal(password, Word(form, "again"))) {
      return std::unexpected(*no);
    }
    edit.verb = "ui_account_set";
    edit.role = role;
    edit.password = password;
    edit.what = "created";
    return edit;
  }
  if (!had) {
    return std::unexpected(std::format("there is no account {}", name));
  }
  if (name == me) {
    return std::unexpected(
        op == "password"
            ? "your own password is changed under My account"
            : "your own account is changed or removed by another admin");
  }
  if (op == "role") {
    const auto role = Word(form, "role");
    if (!auth::ParseRoleName(role)) {
      return std::unexpected("a role is admin, operator or viewer");
    }
    if (role == *had) {
      return std::unexpected(std::format("{} is {} already", name, role));
    }
    edit.verb = "ui_account_set";
    edit.role = role;
    edit.what = "role";
    return edit;
  }
  if (op == "password") {
    const auto password = Word(form, "password");
    if (auto no = NewPasswordRefusal(password, Word(form, "again"))) {
      return std::unexpected(*no);
    }
    edit.verb = "ui_password";
    edit.password = password;
    edit.what = "password";
    return edit;
  }
  edit.verb = "ui_account_delete";
  edit.what = "removed";
  return edit;
}

auto PasswordFormRefusal(const json& form) -> std::optional<std::string> {
  const auto current = Word(form, "current");
  const auto password = Word(form, "password");
  if (current.empty()) return "type your current password";
  if (auto no = NewPasswordRefusal(password, Word(form, "again"))) return no;
  if (password == current) {
    return "the new password is the one you have";
  }
  return std::nullopt;
}

auto MovedTo(std::string_view path) -> std::optional<std::string> {
  while (path.size() > 1 && path.back() == '/') path.remove_suffix(1);
  static const std::pair<std::string_view, std::string_view> kMoved[] = {
      {"/settings/prefs", "/account#my-preferences"},
      {"/settings/account", "/account"},
      {"/settings/ssh/keys", "/account#my-ssh"},
      {"/settings/ssh", "/settings/access#ssh"},
      {"/settings/certificate", "/settings/access#console-certificate"},
      {"/settings/users", "/settings/access#console-users"},
      {"/account/password", "/account#password"},
  };
  for (const auto& [from, to] : kMoved) {
    if (path == from) return std::string(to);
  }
  return std::nullopt;
}

auto MovedAnchors() -> const json& {
  static const json kAnchors = {
      {"my-preferences", "/account#my-preferences"},
      {"prefs-*", "/account#my-preferences"},
      {"my-account", "/account#my-ssh"},
      {"ssh-keys", "/account#my-ssh"},
      {"ssh-key-form", "/account#my-ssh"},
      {"console-certificate", "/settings/access#console-certificate"},
      {"ssh", "/settings/access#ssh"},
      {"ssh-service", "/settings/access#ssh"},
      {"ssh-zones", "/settings/access#ssh"},
      {"ssh-host-keys", "/settings/access#ssh-host-keys"},
      {"ssh-everyone", "/settings/access#ssh-everyone"},
      {"ssh-root", "/settings/access#ssh-root"},
  };
  return kAnchors;
}

}  // namespace einheit::adapters::fw
