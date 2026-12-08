/// @file files.h
/// @brief Writing the files sshd trusts: atomically, with their modes.
///
/// sshd refuses an `authorized_keys` that a user other than root (or
/// its owner) could write, and so does this box: every file here is
/// written to a temporary name beside it, given its mode, synced and
/// renamed into place, so that nothing ever reads half a file or one
/// with the wrong mode.
#ifndef INCLUDE_F_SSH_FILES_H_
#define INCLUDE_F_SSH_FILES_H_

#include <sys/types.h>

#include <expected>
#include <string>
#include <utility>
#include <vector>

namespace f::ssh {

/// Write `content` to `path` atomically with `mode`, creating missing
/// parent directories with `dir_mode`. Owned by whoever runs this
/// (root on a box).
auto WriteFileAtomic(const std::string& path, const std::string& content,
                     mode_t mode, mode_t dir_mode)
    -> std::expected<void, std::string>;

/// Run `argv` (searched in PATH) and wait for it.
/// @returns (exit code, stdout and stderr), the trailing newline gone;
///   127 when it could not be run.
auto RunCommand(const std::vector<std::string>& argv)
    -> std::pair<int, std::string>;

/// The file's text, or empty when it cannot be read.
auto ReadText(const std::string& path) -> std::string;

}  // namespace f::ssh

#endif  // INCLUDE_F_SSH_FILES_H_
