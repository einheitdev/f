/// @file backup_page.cc
/// @brief Settings, Backup's stored backups (adapters/fw/backup_page.h).

#include "adapters/fw/backup_page.h"

#include <array>
#include <format>
#include <utility>

#include "adapters/fw/updates_page.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

auto Str(const json& j, const char* key, std::string fallback = "")
    -> std::string {
  return j.is_object() && j.contains(key) && j[key].is_string()
             ? j[key].get<std::string>()
             : fallback;
}

auto Int(const json& j, const char* key, std::int64_t fallback = 0)
    -> std::int64_t {
  return j.is_object() && j.contains(key) && j[key].is_number()
             ? j[key].get<std::int64_t>()
             : fallback;
}

constexpr std::array<std::pair<const char*, const char*>, 7> kDays = {{
    {"mon", "Monday"},
    {"tue", "Tuesday"},
    {"wed", "Wednesday"},
    {"thu", "Thursday"},
    {"fri", "Friday"},
    {"sat", "Saturday"},
    {"sun", "Sunday"},
}};

auto DayName(std::string_view day) -> std::string {
  for (const auto& [key, name] : kDays) {
    if (day == key) return name;
  }
  return std::string(day);
}

}  // namespace

auto ScheduleWords(const json& config) -> std::string {
  const auto mode = Str(config, "schedule", "off");
  const auto at = Str(config, "at", "03:00");
  if (mode == "daily") return "daily at " + at;
  if (mode == "weekly") {
    return std::format("weekly on {} at {}", DayName(Str(config, "day")),
                       at);
  }
  if (mode == "change") return "after every applied change";
  return "off";
}

auto TriggerLabel(std::string_view trigger)
    -> std::pair<std::string, std::string> {
  if (trigger == "schedule") return {"scheduled", "clock"};
  if (trigger == "change") return {"after a change", "check"};
  return {"by hand", "user"};
}

auto BackupsView(const json& status, const std::string& role) -> json {
  json v;
  const bool answered = status.is_object();
  const bool feature = !answered || status.value("feature", true);
  v["answered"] = answered;
  v["feature"] = feature;
  v["feature_off"] = Str(status, "feature_off");
  v["config_error"] = Str(status, "config_error");
  v["may_take"] = answered && (role == "admin" || role == "operator");
  v["may_admin"] = answered && feature && role == "admin";
  v["may_restore"] = answered && role == "admin";

  const auto& cfg = answered && status.contains("config") &&
                            status["config"].is_object()
                        ? status["config"]
                        : json::object();
  const auto mode = Str(cfg, "schedule", "off");
  v["schedule"] = {{"mode", mode},
                   {"at", Str(cfg, "at", "03:00")},
                   {"day", Str(cfg, "day", "sun")},
                   {"keep_last", Int(cfg, "keep_last", 14)},
                   {"keep_days", Int(cfg, "keep_days", 0)},
                   {"words", ScheduleWords(cfg)},
                   {"timed", mode == "daily" || mode == "weekly"},
                   {"next_s", Int(status, "next_s")}};
  v["modes"] = json::array();
  for (const auto& [value, label] :
       std::array<std::pair<const char*, const char*>, 4>{{
           {"off", "Off"},
           {"daily", "Daily"},
           {"weekly", "Weekly"},
           {"change", "After a change"},
       }}) {
    v["modes"].push_back(
        {{"value", value}, {"label", label}, {"on", mode == value}});
  }
  v["days"] = json::array();
  for (const auto& [key, name] : kDays) {
    v["days"].push_back({{"value", key},
                         {"label", name},
                         {"on", Str(cfg, "day", "sun") == key}});
  }

  v["rows"] = json::array();
  std::int64_t total = 0;
  if (answered && status.contains("backups") &&
      status["backups"].is_array()) {
    for (const auto& b : status["backups"]) {
      const auto trigger = Str(b, "trigger", "manual");
      const auto [label, icon] = TriggerLabel(trigger);
      const auto digest = Str(b, "digest");
      total += Int(b, "size");
      v["rows"].push_back({{"id", Str(b, "id")},
                           {"at_s", Int(b, "at_s")},
                           {"trigger", trigger},
                           {"trigger_label", label},
                           {"icon", icon},
                           {"by", Str(b, "by")},
                           {"size", HumanBytes(Int(b, "size"))},
                           {"version", Str(b, "version")},
                           {"digest", digest},
                           {"digest_short", digest.substr(0, 8)}});
    }
  }
  v["count"] = v["rows"].size();
  v["total"] = HumanBytes(total);
  return v;
}

}  // namespace einheit::adapters::fw
