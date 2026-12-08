/// @file run.h
/// @brief Running a helper program from the system-configuration code:
/// an argument vector, never a shell.
///
/// The service, time, storage and dnsmasq checks ask systemctl,
/// journalctl, chronyc, chronyd and dnsmasq. They used to build a
/// command line and hand it to popen(), so /bin/sh read it: harmless
/// while every word was the CLI's own, a shell the day one was not. Now
/// each is an argument vector started with fork and execvp, and a word
/// is one argument whatever is in it.

#ifndef INCLUDE_F_SYSCONFIG_RUN_H_
#define INCLUDE_F_SYSCONFIG_RUN_H_

#include <string>
#include <utility>
#include <vector>

namespace f::sysconfig {

/// Which of a program's output is kept.
enum class Output {
  /// Standard output only; standard error goes to /dev/null.
  kStdout,
  /// Standard output and standard error, interleaved.
  kBoth,
};

/// Run `argv` (argv[0] looked up on PATH, no shell) with standard input
/// from /dev/null, and collect its output.
/// @returns Its exit status (127 when it could not be started, -1 when
///     it was ended by a signal or could not be forked) and the output.
auto RunArgv(const std::vector<std::string>& argv, Output keep)
    -> std::pair<int, std::string>;

/// A command template's words with every `{}` in a word replaced by
/// `value`: `{"systemctl", "show", "{}", "-p", "Result"}` and a unit.
/// The value is never split into more words.
auto FillArgv(const std::vector<std::string>& tmpl,
              const std::string& value) -> std::vector<std::string>;

/// A command written as one line, split on blanks into its words. For a
/// command given on a command line (`f-sysconf --chronyc-cmd`); there
/// is no quoting: a word with a blank in it cannot be written.
auto SplitWords(const std::string& line) -> std::vector<std::string>;

}  // namespace f::sysconfig

#endif  // INCLUDE_F_SYSCONFIG_RUN_H_
