/// @file backup_verb.cc
/// @brief f-confd's `backup` verb (f/confd/backup_verb.h).

#include "f/confd/backup_verb.h"

#include <array>
#include <cctype>
#include <format>
#include <string_view>

#include <nlohmann/json.hpp>

namespace f::confd {
namespace {

namespace proto = einheit::cli::protocol;
using json = nlohmann::json;

auto Refusal(std::string code, std::string message, std::string hint = "")
    -> proto::Response {
  proto::Response r;
  r.status = proto::ResponseStatus::Error;
  r.error = proto::ResponseError{std::move(code), std::move(message),
                                 std::move(hint)};
  return r;
}

auto AllOf(std::string_view s, std::string_view alphabet) -> bool {
  return s.find_first_not_of(alphabet) == std::string_view::npos;
}

/// `20261208T030000Z-1a2b`: what f-backup names a backup.
auto IsBackupId(std::string_view id) -> bool {
  if (id.size() != 21) return false;
  for (std::size_t i = 0; i < id.size(); ++i) {
    const auto c = static_cast<unsigned char>(id[i]);
    bool ok = false;
    if (i < 8 || (i > 8 && i < 15)) {
      ok = std::isdigit(c);
    } else if (i == 8) {
      ok = c == 'T';
    } else if (i == 15) {
      ok = c == 'Z';
    } else if (i == 16) {
      ok = c == '-';
    } else {
      ok = std::isdigit(c) || (c >= 'a' && c <= 'f');
    }
    if (!ok) return false;
  }
  return true;
}

auto IsUser(std::string_view u) -> bool {
  return u.size() <= 64 &&
         AllOf(u,
               "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
               "0123456789._-@");
}

auto Flag(const proto::Request& req, const char* key) -> std::string {
  const auto it = req.flags.find(key);
  return it == req.flags.end() ? std::string() : it->second;
}

/// What a role may do. An empty role is a local caller that named
/// none (root on the box, a script): f-control membership is the
/// boundary for it, as for every other verb of this socket.
auto RoleMay(std::string_view role, std::string_view action) -> bool {
  if (role.empty() || role == "admin") return true;
  if (action == "status") return true;
  if (role == "operator") return action == "now" || action == "get";
  return false;
}

}  // namespace

auto BackupArgv(const proto::Request& req, const std::string& tool)
    -> std::expected<std::vector<std::string>, std::string> {
  constexpr std::string_view kUsage =
      "usage: backup status | now | get <id> | delete <id> | schedule "
      "off|daily|weekly|change | keep";
  if (req.args.empty() || req.args.size() > 2) {
    return std::unexpected(std::string(kUsage));
  }
  const auto& action = req.args[0];
  constexpr std::array<std::string_view, 6> kActions = {
      "status", "now", "get", "delete", "schedule", "keep"};
  bool known = false;
  for (const auto a : kActions) known = known || action == a;
  if (!known) {
    return std::unexpected(
        std::format("unknown backup action '{}'", action.substr(0, 32)));
  }
  if (!RoleMay(req.role, action)) {
    return std::unexpected(std::format(
        "`backup {}` is {}; you are signed in as {}", action,
        action == "now" || action == "get" ? "an operator's or an admin's"
                                           : "an admin's",
        req.role));
  }
  std::vector<std::string> argv{tool, "--json"};
  if (!req.user.empty() && IsUser(req.user)) {
    argv.push_back("--by");
    argv.push_back(req.user);
  }
  const bool takes_word = action == "get" || action == "delete" ||
                          action == "schedule";
  if (takes_word != (req.args.size() == 2)) {
    return std::unexpected(std::string(kUsage));
  }
  if (action == "status") {
    argv.push_back("status");
  } else if (action == "now") {
    argv.insert(argv.end(), {"take", "--trigger", "manual"});
  } else if (action == "get" || action == "delete") {
    if (!IsBackupId(req.args[1])) {
      return std::unexpected(std::format("'{}' is not a backup id",
                                         req.args[1].substr(0, 32)));
    }
    argv.push_back(action);
    argv.push_back(req.args[1]);
  } else if (action == "schedule") {
    const auto& mode = req.args[1];
    if (mode != "off" && mode != "daily" && mode != "weekly" &&
        mode != "change") {
      return std::unexpected("a schedule is off, daily, weekly or change");
    }
    argv.push_back("schedule");
    argv.push_back(mode);
    const auto at = Flag(req, "at");
    if (!at.empty()) {
      if (at.size() != 5 || at[2] != ':' ||
          !AllOf(at.substr(0, 2) + at.substr(3), "0123456789")) {
        return std::unexpected("a time is HH:MM");
      }
      argv.push_back("--at");
      argv.push_back(at);
    }
    const auto day = Flag(req, "day");
    if (!day.empty()) {
      if (day.size() > 9 || !AllOf(day, "abcdefghijklmnopqrstuvwxyz")) {
        return std::unexpected("a day is mon to sun");
      }
      argv.push_back("--day");
      argv.push_back(day);
    }
  } else {
    argv.push_back("keep");
    for (const auto* key : {"last", "days"}) {
      const auto v = Flag(req, key);
      if (v.empty()) continue;
      if (v.size() > 5 || !AllOf(v, "0123456789")) {
        return std::unexpected(
            std::format("`keep {}` is a whole number", key));
      }
      argv.push_back(std::string("--") + key);
      argv.push_back(v);
    }
    if (argv.back() == "keep") {
      return std::unexpected("keep how many (last) or how long (days)?");
    }
  }
  return argv;
}

auto BackupVerb(std::string tool, UpdateRunner run)
    -> einheit::cli::confd::ProductVerb {
  return [tool = std::move(tool),
          run = std::move(run)](const proto::Request& req) {
    const auto argv = BackupArgv(req, tool);
    if (!argv) return Refusal("bad_request", argv.error());
    const auto [rc, out] = run(*argv);
    const auto parsed = json::parse(out, nullptr, false);
    if (parsed.is_discarded() || !parsed.is_object()) {
      return Refusal(
          "backup_failed",
          std::format("f-backup answered nothing it could read (exit "
                      "{})",
                      rc),
          "journalctl -u f-confd");
    }
    if (rc != 0 || parsed.value("ok", true) == false) {
      return Refusal("refused",
                     parsed.value("error", std::string("refused")));
    }
    proto::Response r;
    const auto body = parsed.dump();
    r.data.assign(body.begin(), body.end());
    return r;
  };
}

}  // namespace f::confd
