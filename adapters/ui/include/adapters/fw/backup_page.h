/// @file backup_page.h
/// @brief Settings, Backup: the backups the box keeps by itself, as
/// `f-backup status` reports them through f-confd, made into what the
/// page shows (the schedule form and the list of stored backups).
///
/// Everything here is a function of its inputs, for the tests.

#ifndef INCLUDE_ADAPTERS_FW_BACKUP_PAGE_H_
#define INCLUDE_ADAPTERS_FW_BACKUP_PAGE_H_

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

#include <nlohmann/json.hpp>

namespace einheit::adapters::fw {

/// What the stored-backups part of the page draws:
///
///     {"feature": true, "feature_off": "", "config_error": "",
///      "may_take": true, "may_admin": false,
///      "schedule": {"mode": "daily", "at": "03:00", "day": "sun",
///                   "keep_last": 14, "keep_days": 0,
///                   "words": "daily at 03:00", "next_s": 1765249200},
///      "modes": [{"value": "off", "label": "Off", "on": false}],
///      "days": [{"value": "mon", "label": "Monday", "on": false}],
///      "rows": [{"id": "20261208T030000Z-1a2b", "at_s": 1765162800,
///                "trigger": "schedule", "trigger_label": "scheduled",
///                "icon": "clock", "by": "", "size": "3 kB",
///                "version": "0.17.0", "digest": "...",
///                "digest_short": "9f2c41d0"}],
///      "count": 1, "total": "3 kB"}
///
/// @param status f-backup's status; null when f-confd did not answer.
/// @param role The caller's role: an operator or an admin takes one,
///   an admin schedules, restores and deletes.
auto BackupsView(const nlohmann::json& status, const std::string& role)
    -> nlohmann::json;

/// A schedule in words: "daily at 03:00", "weekly on Sunday at 03:00",
/// "after every applied change", "off".
auto ScheduleWords(const nlohmann::json& config) -> std::string;

/// A trigger as the list says it, and the icon in front of it:
/// manual ("by hand", "user"), schedule ("scheduled", "clock"),
/// change ("after a change", "check").
auto TriggerLabel(std::string_view trigger)
    -> std::pair<std::string, std::string>;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_BACKUP_PAGE_H_
