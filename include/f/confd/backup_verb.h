/// @file backup_verb.h
/// @brief f-confd's door to the box's stored backups: one product verb,
/// `backup`, that runs `f-backup` and hands back its answer.
///
/// The backups are root's (/var/lib/f/backups, 0700, files 0600). The
/// console runs as www-data and the CLI as a member of f-control, so
/// neither reads them: they ask f-confd, which runs `f-backup` with the
/// caller's name and answers with what it printed.
///
/// Nothing a client sends is a path: an id is held to the shape
/// f-backup gives one, a schedule to four words, a time and a day to
/// their alphabets, the retention to numbers, and the arguments go
/// into an argument vector, never a shell.
///
/// Roles. The request's role is advisory (any member of f-control may
/// write to this socket), so the CLI and the console check it first;
/// f-confd refuses what a role that says what it is may not do: a
/// viewer only reads the list, an operator also takes and downloads,
/// an admin also schedules, restores and deletes.
#ifndef INCLUDE_F_CONFD_BACKUP_VERB_H_
#define INCLUDE_F_CONFD_BACKUP_VERB_H_

#include <expected>
#include <string>
#include <vector>

#include "einheit/cli/confd/runtime.h"
#include "einheit/cli/protocol/envelope.h"
#include "f/confd/update_verb.h"

namespace f::confd {

/// The verb's name on the wire.
inline constexpr const char* kBackupVerb = "backup";

/// The argument vector for one request, or why it is refused.
/// `args[0]` is the action: `status`, `now`, `get <id>`, `delete <id>`,
/// `schedule <off|daily|weekly|change>` (flags `at`, `day`) or `keep`
/// (flags `last`, `days`).
/// @param req The client's request.
/// @param tool The `f-backup` to run.
auto BackupArgv(const einheit::cli::protocol::Request& req,
                const std::string& tool)
    -> std::expected<std::vector<std::string>, std::string>;

/// The verb. Answers with f-backup's JSON; an error with its sentence
/// when it refuses.
/// @param tool The `f-backup` to run.
/// @param run How to run it (RealUpdateRunner on a box).
auto BackupVerb(std::string tool, UpdateRunner run)
    -> einheit::cli::confd::ProductVerb;

}  // namespace f::confd

#endif  // INCLUDE_F_CONFD_BACKUP_VERB_H_
