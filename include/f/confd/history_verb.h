/// @file history_verb.h
/// @brief f-confd's door to the configuration's history: one product
/// verb, `history`, that runs `f-history` and hands back its answer;
/// and the note of a system commit's comment that f-history reads to
/// write the commit's message.
///
/// The repository (/var/lib/f/config.git) and its key are root's. The
/// console and the CLI ask f-confd, which runs `f-history` with the
/// caller's name. A push is not run here (f-confd has no network): the
/// verb starts f-history-push.service.
///
/// Nothing a client sends is a path or reaches a shell: a revision is
/// hex, a remote an SSH address f-history checks again, a branch a ref
/// name, and the arguments are an argument vector.
///
/// Roles, as for `backup` (the request's role is advisory; the clients
/// check it first): reading the log and a commit is everybody's, the
/// configuration of a commit for a restore, the remote and a push are
/// an admin's.
#ifndef INCLUDE_F_CONFD_HISTORY_VERB_H_
#define INCLUDE_F_CONFD_HISTORY_VERB_H_

#include <cstdint>
#include <expected>
#include <functional>
#include <string>
#include <vector>

#include "einheit/cli/confd/runtime.h"
#include "einheit/cli/protocol/envelope.h"
#include "f/confd/update_verb.h"

namespace f::confd {

/// The verb's name on the wire.
inline constexpr const char* kHistoryVerb = "history";

/// Where f-history reads who commented a system commit.
inline constexpr const char* kHistoryNotes =
    "/var/lib/f/history/notes.jsonl";

/// The argument vector for one request, or why it is refused.
/// `args[0]`: `status`, `log [<n>]`, `show <rev>`, `get <rev>`,
/// `remote <url>` (flag `branch`), `remote-clear`, `push`.
auto HistoryArgv(const einheit::cli::protocol::Request& req,
                 const std::string& tool)
    -> std::expected<std::vector<std::string>, std::string>;

/// The verb. Answers with f-history's JSON.
auto HistoryVerb(std::string tool, UpdateRunner run)
    -> einheit::cli::confd::ProductVerb;

/// The line a system commit leaves for f-history: who asked and what
/// they said it is for. Empty when there is nothing to note.
auto HistoryNote(const std::string& user, const std::string& comment,
                 std::int64_t now_s) -> std::string;

/// Append `line` to `path`, creating its directory 0700 and the file
/// 0600. False when it could not be written.
auto AppendNote(const std::string& path, const std::string& line) -> bool;

/// `inner` (the change rules), and for a commit it lets through, the
/// note of who asked and what they said it is for, appended to
/// `notes_path` for f-history: the comment a client sends with a commit
/// (`kCommentFlag`) becomes the message of the history's commit.
auto HistoryNotingGuard(einheit::cli::confd::CommitGuard inner,
                        std::string notes_path,
                        std::function<std::int64_t()> now_s)
    -> einheit::cli::confd::CommitGuard;

}  // namespace f::confd

#endif  // INCLUDE_F_CONFD_HISTORY_VERB_H_
