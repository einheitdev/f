/// @file ssh_page.cc
/// @brief My account, SSH keys and Settings, Access, SSH.

#include "adapters/fw/ssh_page.h"

#include <algorithm>
#include <format>

#include "adapters/fw/console_listen.h"
#include "f/sysconfig/parse.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace sc = ::f::sysconfig;

auto SshOf(const std::string& text) -> sc::SshService {
  if (text.empty()) return {};
  const auto parsed = sc::ParseSystemConfigString(text);
  return parsed ? parsed->ssh : sc::SshService{};
}

auto PasswordWord(const sc::SshService& s) -> std::string {
  if (!s.password) return "default";
  return *s.password ? "on" : "off";
}

auto Same(const sc::SshService& a, const sc::SshService& b) -> bool {
  return a.stated == b.stated && a.enabled == b.enabled &&
         a.port == b.port && a.password == b.password &&
         a.root_login == b.root_login;
}

auto ServiceJson(const sc::SshService& s) -> json {
  return {{"managed", s.stated},
          {"enabled", s.enabled ? "on" : "off"},
          {"port", s.port},
          {"password", PasswordWord(s)},
          {"root_login", s.root_login}};
}

/// A key as the page lists it.
auto KeyRows(const json& keys) -> json {
  auto out = json::array();
  if (!keys.is_array()) return out;
  for (const auto& k : keys) {
    const auto added = k.value("added", std::string());
    out.push_back({{"fingerprint", k.value("fingerprint", std::string())},
                   {"type", k.value("type", std::string())},
                   {"bits", k.value("bits", 0)},
                   {"comment", k.value("comment", std::string())},
                   {"added", added.substr(0, 10)},
                   {"added_at", added},
                   {"added_by", k.value("added_by", std::string())}});
  }
  return out;
}

auto AccountOf(const json& keys, const std::string& name) -> json {
  for (const auto& a : keys.value("accounts", json::array())) {
    if (a.value("name", std::string()) == name) return a;
  }
  return json::object();
}

/// What the state of a console user's SSH access is, in words.
auto StateWords(const json& account, int keys, bool managed) -> json {
  const auto state = account.value("state", std::string());
  if (keys == 0) {
    return {{"state", "no-keys"},
            {"word", "no key"},
            {"tone", "muted"},
            {"text", "no key: add one to sign in over SSH"}};
  }
  if (!managed) {
    return {{"state", "unmanaged"},
            {"word", "kept"},
            {"tone", "muted"},
            {"text", "kept, and used once this box runs SSH (Settings, "
                     "Access, SSH)"}};
  }
  if (state == "active") {
    return {{"state", "active"},
            {"word", "active"},
            {"tone", "good"},
            {"text", "signs in over SSH with a key"}};
  }
  if (state.empty()) {
    return {{"state", "pending"},
            {"word", "pending"},
            {"tone", "warn"},
            {"text", "the account has not been made yet"}};
  }
  return {{"state", state},
          {"word", state},
          {"tone", state == "error" ? "bad" : "warn"},
          {"text", account.value("detail", state)}};
}

}  // namespace

auto SshView(const SshViewInput& in) -> json {
  json out = {{"shown", false}};
  if (!in.feature || (in.role != "admin" && in.role != "operator")) {
    return out;
  }
  out["shown"] = true;
  out["may_set"] = in.role == "admin";
  out["user"] = in.user;
  const auto run = SshOf(in.running);
  const auto cand = SshOf(in.candidate.empty() ? in.running : in.candidate);
  const bool managed = run.stated && run.enabled;
  auto service = ServiceJson(run);
  service["state"] = in.service.empty() ? std::string("unknown")
                                        : in.service;
  service["staged"] = !Same(run, cand);
  service["form"] = ServiceJson(cand);
  const bool answered = in.keys.is_object();
  service["password_effective"] = "";
  if (answered && !run.password) {
    service["password_effective"] =
        in.keys.value("password_effective", false) ? "on" : "off";
  }
  out["service"] = service;
  out["managed"] = managed;

  // Where the port is reached from: the policy's rules, read the way
  // the console's own port is.
  auto zones = json::array();
  bool admitted = false;
  for (const auto& z :
       ListenZones(in.policy, static_cast<std::uint16_t>(cand.port))) {
    admitted = admitted || z.admits;
    zones.push_back({{"zone", z.name},
                     {"admits", z.admits},
                     {"uplink", z.uplink},
                     {"port", cand.port}});
  }
  out["zones"] = zones;
  out["admitted"] = admitted;
  out["host_keys"] = in.host_keys;
  out["error"] = in.keys_error;

  const auto users = answered ? in.keys.value("users", json::object())
                              : json::object();
  // My account.
  {
    json mine = {{"name", in.user}, {"role", in.role}};
    const auto me = users.contains(in.user) ? users[in.user] : json::object();
    mine["keys"] = KeyRows(me.value("keys", json::array()));
    mine["status"] = StateWords(AccountOf(in.keys, in.user),
                                static_cast<int>(mine["keys"].size()),
                                managed);
    out["account"] = mine;
  }
  if (in.role == "admin") {
    auto everyone = json::array();
    for (const auto& [name, u] : users.items()) {
      const auto keys = KeyRows(u.value("keys", json::array()));
      everyone.push_back(
          {{"name", name},
           {"role", u.value("role", std::string())},
           {"keys", keys},
           {"status", StateWords(AccountOf(in.keys, name),
                                 static_cast<int>(keys.size()), managed)}});
    }
    out["everyone"] = everyone;
    out["root"] = KeyRows(answered ? in.keys.value("root", json::array())
                                   : json::array());
    out["root_file_keys"] =
        answered ? in.keys.value("root_file_keys", 0) : 0;
    out["root_file"] = answered ? in.keys.value("root_file", std::string())
                                : std::string();
    out["sync_errors"] = answered
                             ? in.keys.value("sync_errors", json::array())
                             : json::array();
  }
  return out;
}

auto SshEditOf(const json& form, const std::string& candidate,
               const std::string& policy)
    -> std::expected<json, std::string> {
  auto word = [&form](const char* k) -> std::string {
    if (!form.contains(k)) return {};
    const auto& v = form[k];
    if (v.is_string()) return v.get<std::string>();
    if (v.is_number_integer()) return std::to_string(v.get<int>());
    if (v.is_boolean()) return v.get<bool>() ? "on" : "off";
    return {};
  };
  if (word("op") == "release") return json{{"op", "ssh_release"}};
  const auto now = SshOf(candidate);
  json op = {{"op", "ssh"}};
  const auto enabled = word("enabled");
  if (!enabled.empty()) {
    if (enabled != "on" && enabled != "off") {
      return std::unexpected("SSH is on or off");
    }
    if (!now.stated || (enabled == "on") != now.enabled) {
      op["enabled"] = enabled;
    }
  }
  int port = now.port;
  if (const auto p = word("port"); !p.empty()) {
    if (p.size() > 5 || p.find_first_not_of("0123456789") != p.npos ||
        std::stoi(p) < 1 || std::stoi(p) > 65535) {
      return std::unexpected(
          std::format("{} is not a port: a number from 1 to 65535", p));
    }
    port = std::stoi(p);
    if (port != now.port || !now.stated) op["port"] = p;
  }
  if (const auto p = word("password"); !p.empty()) {
    if (p != "on" && p != "off" && p != "default") {
      return std::unexpected("passwords are on, off or the default");
    }
    if (p != PasswordWord(now)) op["password"] = p;
  }
  if (const auto r = word("root_login"); !r.empty()) {
    if (r != "keys" && r != "off") {
      return std::unexpected("root signs in with a key, or not at all");
    }
    if (r != now.root_login) op["root_login"] = r;
  }
  if (op.size() == 1) {
    if (now.stated) return std::unexpected("nothing was changed");
    // Handing sshd to f, with every setting at its default.
    op["enabled"] = "on";
  }
  // Never a port nobody reaches: the policy admits it, not this.
  const bool on = op.contains("enabled") ? op["enabled"] == "on"
                                          : (!now.stated || now.enabled);
  if (on) {
    const auto zones =
        ListenZones(policy, static_cast<std::uint16_t>(port));
    const bool admitted =
        std::any_of(zones.begin(), zones.end(),
                    [](const ListenZone& z) { return z.admits; });
    if (!admitted) {
      return std::unexpected(std::format(
          "the policy admits TCP {} on no zone, so SSH would be reached "
          "from nowhere: admit it first, on the zones it should be "
          "reached from (SSH, Reached from, or Policy, Rules)",
          port));
    }
  }
  return op;
}

}  // namespace einheit::adapters::fw
