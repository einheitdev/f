/// @file updates_page.h
/// @brief Settings, Updates: the box's own update, as f-update reports
/// it (`deploy/f_update.py` `status`), made into what the page shows.
///
/// The page is the console's face of `einheit-f show update` and the
/// `update` verbs: the version installed and the channel, the last
/// check and what it found with its changes, the steps of an update in
/// hand, the confirm window with its countdown, the outcome, the
/// history, and Debian's own security updates. f-confd answers it
/// (`update status`); while an update restarts f-confd and the console
/// itself, the adapter reads f-update's state file instead, so the
/// steps go on showing through the restart.
///
/// Everything here is a function of its inputs, for the tests.

#ifndef INCLUDE_ADAPTERS_FW_UPDATES_PAGE_H_
#define INCLUDE_ADAPTERS_FW_UPDATES_PAGE_H_

#include <cstdint>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace einheit::adapters::fw {

/// Where f-update keeps its state, read when f-confd does not answer.
inline constexpr const char* kUpdateStateFile =
    "/var/lib/f/update/state.json";

/// What the page draws, from f-update's status and who is asking.
///
///     {"may_change": true, "feature": true, "feature_off": "",
///      "installed": "0.17.0-1", "channel": "stable",
///      "channels": [{"value": "stable", "label": "Stable", "on": true}],
///      "repository": "https://einheit.dev/repo", "key_present": true,
///      "key": "...", "checked": true, "check_ok": true,
///      "check_s": 1765200000, "check_error": "",
///      "has_available": true,
///      "available": {"version": "0.17.1-1", "size": "21.3 MB",
///                    "changes": "...", "downloaded": false},
///      "phase": "idle", "busy": false, "step": "",
///      "steps": [{"n": 1, "title": "Download", "note": "",
///                 "state": "done|wait|todo"}],
///      "has_pending": false,
///      "pending": {"to": "...", "from": "...", "by": "...",
///                  "left_s": 312, "left": "5:12", "deadline_s": ...},
///      "has_last": true,
///      "last": {"verb": "apply", "outcome": "rolled-back",
///               "message": "...", "state": "bad", "at_s": ...},
///      "history": [{"at_s": ..., "verb": "check", "outcome": "ok",
///                   "by": "alice", "message": "...", "state": "good"}],
///      "security": {"shown": true, "automatic": false, "words": "...",
///                   "state": "warn", "pending": "3", "last_run": "",
///                   "f_excluded": true},
///      "windows": [{"minutes": 10, "label": "10 min",
///                   "selected": true}],
///      "live": true}
///
/// `live` is whether the page should go on asking: something is in
/// hand or waiting to be confirmed.
/// @param status f-update's status (or its state file, which has a
///   subset of the same keys).
/// @param role The caller's role: only an admin changes anything.
/// @param now_s Seconds since the epoch, for the countdown.
auto UpdatesView(const nlohmann::json& status, const std::string& role,
                 std::int64_t now_s) -> nlohmann::json;

/// The bar's line for an update that waits to be confirmed, or "" when
/// none does: "0.17.1-1 is installed and goes back to 0.17.0-1 in 4:12
/// unless confirmed".
auto UpdatePendingLine(const nlohmann::json& status, std::int64_t now_s)
    -> std::string;

/// A version's changes as the page shows them: the CHANGELOG's
/// Markdown without its marks (headings as words, a bullet as one,
/// bold, code and links as their text).
auto PlainChanges(std::string_view text) -> std::string;

/// A message from f-update's history in pieces the page draws: text,
/// a moment (`{"kind": "time", "ts": ...}`, written in the reader's
/// way) and code (what was in backticks). Line breaks become spaces.
auto MessageParts(std::string_view text) -> nlohmann::json;

/// A byte count as people read it: "21.3 MB".
auto HumanBytes(std::int64_t n) -> std::string;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_UPDATES_PAGE_H_
