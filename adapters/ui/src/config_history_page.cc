/// @file config_history_page.cc
/// @brief Settings, History (adapters/fw/config_history_page.h).

#include "adapters/fw/config_history_page.h"

#include <algorithm>
#include <format>

#include "adapters/fw/policy_check.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

auto Str(const json& j, const char* key) -> std::string {
  return j.is_object() && j.contains(key) && j[key].is_string()
             ? j[key].get<std::string>()
             : std::string();
}

auto Int(const json& j, const char* key) -> std::int64_t {
  return j.is_object() && j.contains(key) && j[key].is_number()
             ? j[key].get<std::int64_t>()
             : 0;
}

/// A commit's kind and window from its trailers, as words.
auto Entry(const json& c) -> json {
  const auto& t = c.contains("trailers") && c["trailers"].is_object()
                      ? c["trailers"]
                      : json::object();
  auto kind = Str(t, "Change-Kind");
  auto window = Str(t, "Confirm-Window");
  if (window.empty() || window == "none") window = "";
  json files = json::array();
  if (c.contains("files") && c["files"].is_array()) files = c["files"];
  return {{"sha", Str(c, "sha")},
          {"short", Str(c, "short")},
          {"at_s", Int(c, "at_s")},
          {"author", Str(c, "author")},
          {"email", Str(c, "email")},
          {"subject", Str(c, "subject")},
          {"kind", kind.empty() ? std::string("change") : kind},
          {"window", window},
          {"window_state", window.starts_with("confirmed") ? "good" : ""},
          {"change_id", Str(t, "Change-Id")},
          {"version", Str(t, "Box-Version")},
          {"files", files},
          {"file_count", files.size()}};
}

}  // namespace

auto ConfigHistoryView(const json& status, const json& log,
                       const std::string& role, std::int64_t now_s)
    -> json {
  json v;
  const bool answered = status.is_object();
  v["answered"] = answered;
  v["feature"] = !answered || status.value("feature", true);
  v["feature_off"] = Str(status, "feature_off");
  v["may_admin"] = answered && role == "admin";
  v["remote"] = Str(status, "remote");
  v["branch"] = Str(status, "branch");
  v["public_key"] = Str(status, "public_key");
  v["host_keys"] = status.is_object() && status.contains("host_keys") &&
                           status["host_keys"].is_array()
                       ? status["host_keys"]
                       : json::array();
  v["head"] = Str(status, "head");
  v["count"] = Int(status, "commits");
  v["behind"] = status.is_object() && status.value("behind", false);
  const auto& push = status.is_object() && status.contains("push") &&
                             status["push"].is_object()
                         ? status["push"]
                         : json::object();
  json p = {{"at_s", Int(push, "at_s")},
            {"pushed_s", Int(push, "pushed_s")},
            {"error", Str(push, "error")},
            {"next_s", Int(push, "next_s")},
            {"attempts", Int(push, "attempts")}};
  if (v["remote"].get<std::string>().empty()) {
    p["state"] = "";
    p["words"] = "no remote";
  } else if (!Str(push, "error").empty()) {
    p["state"] = "bad";
    p["words"] = "failed";
  } else if (v["behind"].get<bool>()) {
    p["state"] = "warn";
    p["words"] = Int(push, "pushed_s") ? "behind" : "not yet";
  } else {
    p["state"] = "good";
    p["words"] = "up to date";
  }
  p["retry_in_s"] = std::max<std::int64_t>(0, Int(push, "next_s") - now_s);
  v["push"] = p;
  v["commits"] = json::array();
  if (log.is_object() && log.contains("commits") &&
      log["commits"].is_array()) {
    for (const auto& c : log["commits"]) v["commits"].push_back(Entry(c));
  }
  return v;
}

auto ConfigCommitView(const json& show, const std::string& role) -> json {
  json v = Entry(show);
  v["may_restore"] = role == "admin";
  v["body"] = Str(show, "body");
  v["parent"] = Str(show, "parent");
  v["cut"] = show.is_object() && show.value("cut", false);
  v["changes"] = json::array();
  if (show.is_object() && show.contains("changes") &&
      show["changes"].is_array()) {
    for (const auto& ch : show["changes"]) {
      const auto status = Str(ch, "status");
      auto diff = DiffSummary(Str(ch, "before"), Str(ch, "after"));
      v["changes"].push_back(
          {{"path", Str(ch, "path")},
           {"status", status},
           {"words", status == "A"   ? "added"
                     : status == "D" ? "removed"
                                     : "changed"},
           {"added", diff.value("added", 0)},
           {"removed", diff.value("removed", 0)},
           {"diff", std::move(diff)}});
    }
  }
  return v;
}

}  // namespace einheit::adapters::fw
