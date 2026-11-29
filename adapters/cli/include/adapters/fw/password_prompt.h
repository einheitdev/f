/// @file password_prompt.h
/// @brief Reading a new password for `set ui user`.
///
/// A password never goes on the command line: there it would sit in
/// the shell history, in `ps`, and in the CLI's own history file. So
/// the verb asks for it. On a terminal it is asked twice with echo off;
/// from a pipe (provisioning scripts, `echo pw | einheit-f set ui user
/// ...`) it is one line of stdin.

#ifndef INCLUDE_ADAPTERS_FW_PASSWORD_PROMPT_H_
#define INCLUDE_ADAPTERS_FW_PASSWORD_PROMPT_H_

#include <cstdio>
#include <expected>
#include <string>

namespace einheit::adapters::fw {

/// Read one line from `in`, without its `\n` or `\r\n`.
/// @param in Stream to read.
/// @returns The line, or an error when nothing could be read.
auto ReadPasswordLine(std::FILE* in) -> std::expected<std::string, std::string>;

/// Ask for a new password on the controlling terminal, twice, with
/// echo off. Terminal settings are always restored.
/// @param tty_fd A read/write descriptor for the terminal.
/// @param who Account the password is for, named in the prompt.
/// @returns The password, or an error (mismatch, cancelled, no input).
auto PromptPasswordOnTty(int tty_fd, const std::string& who)
    -> std::expected<std::string, std::string>;

/// The default reader: the terminal when stdin is one, else a line of
/// stdin.
/// @param who Account the password is for.
/// @returns The password, or an error.
auto ReadNewPassword(const std::string& who)
    -> std::expected<std::string, std::string>;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_PASSWORD_PROMPT_H_
