/// @file config_history_page.h
/// @brief Settings, History: the configuration's history in git, as
/// `f-history status`, `log` and `show` report it through f-confd, made
/// into what the page shows: the remote with the box's deploy key and
/// the pinned host key, the push, the commits, and one commit's diff.
///
/// Everything here is a function of its inputs, for the tests.

#ifndef INCLUDE_ADAPTERS_FW_CONFIG_HISTORY_PAGE_H_
#define INCLUDE_ADAPTERS_FW_CONFIG_HISTORY_PAGE_H_

#include <cstdint>
#include <string>

#include <nlohmann/json.hpp>

namespace einheit::adapters::fw {

/// The page: `{answered, feature, feature_off, may_admin, remote,
/// branch, public_key, host_keys, push: {state, words, at_s, error,
/// next_s}, behind, commits: [{sha, short, at_s, author, subject,
/// kind, window, files}]}`.
/// @param status f-history's status; null when f-confd did not answer.
/// @param log f-history's log.
/// @param role The caller's role: an admin sets the remote, pushes and
///   restores.
/// @param now_s Seconds since the epoch.
auto ConfigHistoryView(const nlohmann::json& status,
                       const nlohmann::json& log, const std::string& role,
                       std::int64_t now_s) -> nlohmann::json;

/// One commit: its entry as the log has it, and per file the diff rows
/// the review draws (`files: [{path, status, words, diff}]`).
auto ConfigCommitView(const nlohmann::json& show, const std::string& role)
    -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_CONFIG_HISTORY_PAGE_H_
