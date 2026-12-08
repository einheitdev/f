/// @file update_verb.h
/// @brief f-confd's door to the box's own update: one product verb,
/// `update`, that runs `f-update` and hands back its answer.
///
/// The console runs as www-data in a read-only file system and the
/// CLI may run as a member of f-control; neither may run apt. They ask
/// f-confd, whose socket is the same group's, and f-confd runs
/// `f-update status` or `f-update request <verb>`. That writes the
/// request down and starts f-update.service, which is where apt runs:
/// f-confd has no network and a read-only /usr, and the package's
/// postinst restarts f-confd, which would kill an apt running under it.
///
/// Nothing a client sends is a path or a word the tool did not list:
/// the verb is one of seven, a version and a channel are held to a
/// strict alphabet, the window to a number, and the arguments go into
/// an argument vector, never a shell.
#ifndef INCLUDE_F_CONFD_UPDATE_VERB_H_
#define INCLUDE_F_CONFD_UPDATE_VERB_H_

#include <chrono>
#include <cstddef>
#include <expected>
#include <functional>
#include <string>
#include <utility>
#include <vector>

#include "einheit/cli/confd/runtime.h"
#include "einheit/cli/protocol/envelope.h"

namespace f::confd {

/// The verb's name on the wire.
inline constexpr const char* kUpdateVerb = "update";

/// The flag that carries an apply's confirm window, in minutes.
inline constexpr const char* kUpdateWindowFlag = "window";

/// Runs an argument vector: (exit status, stdout).
using UpdateRunner = std::function<std::pair<int, std::string>(
    const std::vector<std::string>&)>;

/// The argument vector for one request, or why it is refused.
/// `args[0]` is the action (`status`, `check`, `download`, `apply`,
/// `confirm`, `rollback`, `channel`), `args[1]` a version for
/// `download` and `apply`, a channel for `channel`.
/// @param req The client's request.
/// @param tool The `f-update` to run.
auto UpdateArgv(const einheit::cli::protocol::Request& req,
                const std::string& tool)
    -> std::expected<std::vector<std::string>, std::string>;

/// The verb: `update <action> [<word>]`. Answers with f-update's JSON;
/// an error when f-update refuses, with its sentence.
/// @param tool The `f-update` to run.
/// @param run How to run it (RealUpdateRunner on a box).
auto UpdateVerb(std::string tool, UpdateRunner run)
    -> einheit::cli::confd::ProductVerb;

/// Runs a program with no shell, stdout captured (at most `most`
/// bytes), stderr to the journal, killed after `timeout`.
auto RealUpdateRunner(std::chrono::seconds timeout,
                      std::size_t most = 1024 * 1024) -> UpdateRunner;

}  // namespace f::confd

#endif  // INCLUDE_F_CONFD_UPDATE_VERB_H_
