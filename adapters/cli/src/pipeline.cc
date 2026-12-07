/// @file pipeline.cc
/// @brief The CLI's half of the change pipeline. See pipeline.h.

#include "adapters/fw/pipeline.h"

#include <charconv>
#include <format>

#include "adapters/fw/policy_check.h"
#include "f/policy_confirm.h"
#include "f/protocol.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

auto Minutes(const std::string& text) -> std::expected<int, std::string> {
  int v = 0;
  const auto* end = text.data() + text.size();
  const auto r = std::from_chars(text.data(), end, v);
  if (text.empty() || r.ec != std::errc() || r.ptr != end ||
      v < ::f::kMinConfirmMinutes || v > ::f::kMaxConfirmMinutes) {
    return std::unexpected(std::format(
        "'{}' is not a confirm window. A window is a whole number of "
        "minutes from {} to {}; leave it out for {}",
        text, ::f::kMinConfirmMinutes, ::f::kMaxConfirmMinutes,
        kDefaultConfirmMinutes));
  }
  return v;
}

auto Str(const json& j, const char* key) -> std::string {
  const auto it = j.find(key);
  return it != j.end() && it->is_string() ? it->get<std::string>()
                                          : std::string();
}

auto Int(const json& j, const char* key) -> std::int64_t {
  const auto it = j.find(key);
  if (it == j.end()) return 0;
  if (it->is_number_integer()) return it->get<std::int64_t>();
  if (it->is_string()) {
    std::int64_t v = 0;
    const auto s = it->get<std::string>();
    std::from_chars(s.data(), s.data() + s.size(), v);
    return v;
  }
  return 0;
}

}  // namespace

auto ParseCommitArgs(const std::vector<std::string>& args, bool confirmed)
    -> std::expected<CommitArgs, std::string> {
  CommitArgs out;
  out.minutes = kDefaultConfirmMinutes;
  bool have_minutes = false;
  for (const auto& a : args) {
    if (a == kIgnoreTestsFlag) {
      out.ignore_tests = true;
      continue;
    }
    if (confirmed && !have_minutes) {
      auto m = Minutes(a);
      if (!m) {
        return std::unexpected(std::format(
            "{}. Usage: commit confirmed [minutes] [{}]", m.error(),
            kIgnoreTestsFlag));
      }
      out.minutes = *m;
      have_minutes = true;
      continue;
    }
    return std::unexpected(std::format(
        "unexpected '{}'. Usage: {} [{}]", a,
        confirmed ? "commit confirmed [minutes]" : "commit",
        kIgnoreTestsFlag));
  }
  return out;
}

auto ParseWindowMinutes(const std::vector<std::string>& args,
                        std::size_t at)
    -> std::expected<int, std::string> {
  if (args.size() <= at) return kDefaultConfirmMinutes;
  return Minutes(args[at]);
}

auto FormatLeft(std::int64_t seconds) -> std::string {
  if (seconds < 0) seconds = 0;
  if (seconds < 60) return std::format("{} s", seconds);
  if (seconds < 3600) {
    const auto s = seconds % 60;
    return s == 0 ? std::format("{} min", seconds / 60)
                  : std::format("{} min {} s", seconds / 60, s);
  }
  const auto m = (seconds % 3600) / 60;
  return m == 0 ? std::format("{} h", seconds / 3600)
                : std::format("{} h {} min", seconds / 3600, m);
}

auto PendingPolicy(const json& status) -> json {
  if (!status.is_object() || !status.value("policy_unconfirmed", false)) {
    return nullptr;
  }
  return {{"kind", "policy"},
          {"by", Str(status, "policy_pending_by")},
          {"from", Str(status, "policy_pending_from")},
          {"summary", Str(status, "policy_pending_summary")},
          {"id", Str(status, "policy_pending_id")},
          {"left_s", Int(status, "policy_revert_in_s")},
          {"window_s", Int(status, "policy_window_s")},
          {"version", Str(status, "policy_pending")},
          {"revert_to", Str(status, "policy_revert_to")},
          {"restores_source",
           status.value("policy_restores_source", false)}};
}

auto PendingSystem(const json& confirm_state, const json& commits) -> json {
  if (!confirm_state.is_object() ||
      !confirm_state.value("pending", false)) {
    return nullptr;
  }
  const auto commit = Str(confirm_state, "commit");
  std::string by;
  if (commits.is_array()) {
    for (const auto& c : commits) {
      if (Str(c, "id") == commit) by = Str(c, "by");
    }
  }
  json out = {{"kind", "system"},
              {"by", by},
              {"from", ""},
              {"summary", ""},
              {"id", commit},
              {"commit", commit},
              {"left_s", Int(confirm_state, "seconds_remaining")}};
  if (confirm_state.contains("check")) {
    out["check"] = confirm_state["check"];
  }
  return out;
}

auto DescribePending(const json& pending) -> std::string {
  if (!pending.is_object()) return "nothing is waiting to be confirmed";
  const bool policy = pending.value("kind", "") == "policy";
  const auto by = Str(pending, "by");
  const auto from = Str(pending, "from");
  const auto summary = Str(pending, "summary");
  std::string out = policy ? "a policy change" : "a system change";
  if (!policy && !Str(pending, "commit").empty()) {
    out += std::format(" (revision {})", Str(pending, "commit"));
  }
  out += by.empty() ? " by an unnamed client" : " by " + by;
  if (!from.empty()) out += std::format(" ({})", from);
  if (!summary.empty()) out += std::format(": {}", summary);
  out += std::format(", {} left", FormatLeft(Int(pending, "left_s")));
  return out;
}

auto BusyText(const json& pending) -> std::string {
  return std::format(
      "{} is live and not confirmed. One change waits at a time, so "
      "nothing was changed. `confirm` keeps it, `rollback now` puts "
      "the previous configuration back; then run this again",
      DescribePending(pending));
}

auto BusyHint() -> std::string {
  return "several changes to make? Make them in one session and they "
         "share one window: run `einheit-f`, then `configure`, the "
         "changes, `commit confirmed`, `confirm`. `show status` names "
         "what is waiting now and how long it has";
}

auto SessionTip() -> std::string {
  return "the next change is refused while this one waits; several "
         "share one window when made inside `configure`";
}

auto NextSteps(const json& pending, bool one_shot)
    -> std::vector<std::string> {
  const std::string p = one_shot ? "einheit-f " : "";
  const bool policy = pending.value("kind", "") == "policy";
  // Three lines, not six: this is printed under every change, and
  // what is printed under everything is read by nobody.
  std::string ends = std::format(
      "`{}confirm` keeps it, `{}rollback now` puts the previous {} back "
      "at once",
      p, p, policy ? "policy" : "system configuration");
  if (policy) {
    ends += std::format(", `{}extend [minutes]` starts the window again",
                        p);
  }
  return {ends, "if you have just cut your own access, do nothing and "
                "wait: it reverts by itself"};
}

auto ApplyRequest(
    int minutes, const std::string& who, const std::string& summary,
    const std::string& id, const std::map<std::string, std::string>& files,
    const std::map<std::string, std::optional<std::string>>& before)
    -> json {
  json out = {{"minutes", minutes},
              {"who", who},
              {"from", "cli"},
              {"summary", summary},
              {"id", id}};
  if (!files.empty()) {
    out["files"] = json::object();
    for (const auto& [path, text] : files) out["files"][path] = text;
  }
  if (!before.empty()) {
    out["before"] = json::object();
    for (const auto& [path, text] : before) {
      if (text) {
        out["before"][path] = *text;
      } else {
        out["before"][path] = nullptr;
      }
    }
  }
  return out;
}

auto ChangeId(std::int64_t now_s, const std::string& who,
              const std::string& text) -> std::string {
  return std::format("{:x}-{}", now_s, Sha256Hex(text + who).substr(0, 6));
}

auto FdTooOld(const json& status) -> std::string {
  const int have = status.is_object()
                       ? status.value("control_protocol", 1)
                       : 1;
  if (have >= ::f::kControlProtocol) return {};
  return std::format(
      "the fd that is running ({}) is older than this einheit-f and "
      "has no confirm window that names its author or puts the policy "
      "file back. Nothing was changed. Restart fd so the installed "
      "one runs (`sudo systemctl restart fd`); `show version` "
      "compares the two",
      status.is_object() ? status.value("fd_version", std::string("?"))
                         : std::string("?"));
}

}  // namespace einheit::adapters::fw
