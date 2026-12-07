/// @file reference.h
/// @brief `docs/reference/cli.md`, written from the commands that are
/// registered.
///
/// The reference was a hand-written page, and it said for months that
/// NTP had no verb after one was added, and that every console page
/// was read-only after the console could change the policy. A page a
/// person has to remember to update is a page that is wrong. This one
/// is made from the `CommandSpec`s the binary registers (name,
/// arguments, role, help) and a test fails when the checked-in file
/// is not what they say.
///
/// What only a person can write (why a thing is the way it is) lives
/// in `docs/reference/cli-notes.md`, which is included whole.

#ifndef INCLUDE_ADAPTERS_FW_REFERENCE_H_
#define INCLUDE_ADAPTERS_FW_REFERENCE_H_

#include <string>
#include <string_view>
#include <vector>

#include "einheit/cli/command_tree.h"

namespace einheit::adapters::fw {

/// How a command relates to the change pipeline, in a few words for
/// the reference's table; empty for a wire command nobody classified,
/// which the reference's test refuses.
auto PipelineOf(const einheit::cli::CommandSpec& spec) -> std::string;

/// A command as it is typed: its path and its arguments, optional
/// ones in brackets, a variadic last one with `...`.
auto Usage(const einheit::cli::CommandSpec& spec) -> std::string;

/// The reference page.
/// @param product The adapter's commands.
/// @param framework The framework's own (help, history, ...).
/// @param notes The hand-written notes, included after the tables.
auto RenderCliReference(
    std::vector<einheit::cli::CommandSpec> product,
    std::vector<einheit::cli::CommandSpec> framework,
    std::string_view notes) -> std::string;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_REFERENCE_H_
