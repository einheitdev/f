/// @file locked.h
/// @brief What `einheit-f --locked` refuses beyond what the framework's
/// locked shell does.
///
/// `--locked` is how the web console's terminal runs `einheit-f`
/// (f-terminal, include/f/terminal.h): as root, for a person whose
/// role the console vouched for, behind a browser. The framework's
/// locked shell already has no pager, no shell escape, no macros or
/// aliases from files and history in memory only. What it cannot know
/// is which of f's own verbs reach outside the CLI: these do, and in
/// locked mode they are refused with a sentence that says where the
/// same thing is done instead.
///
/// - `edit`, `set editor`: run an editor, which is a shell to whoever
///   knows its escape (`:!sh` in vi), as root.
/// - `load config`, `set ui certificate`: read a file named on the
///   command line, any file root may read.
/// - `new file`, `rename file`, `delete file`: write, move or remove a
///   file named on the command line; in locked mode only a plain name
///   in the policy's own directory, never a path.
///
/// Everything else `einheit-f` runs as a helper (fwl, ip, journalctl,
/// systemctl, f-install) is a fixed program with arguments the CLI
/// builds, and stays.

#ifndef INCLUDE_ADAPTERS_FW_LOCKED_H_
#define INCLUDE_ADAPTERS_FW_LOCKED_H_

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace einheit::adapters::fw {

/// Why a request is refused in locked mode, or nullopt.
/// @param command The wire command (`edit`, `load_config`, ...).
/// @param args Its arguments.
auto LockedRefusal(std::string_view command,
                   const std::vector<std::string>& args)
    -> std::optional<std::string>;

/// True for a policy file's plain name: letters, digits, `.`, `_` and
/// `-`, not beginning with `.`, at most 64 long.
auto IsPlainFileName(std::string_view name) -> bool;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_LOCKED_H_
