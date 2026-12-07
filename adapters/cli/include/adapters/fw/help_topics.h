/// @file help_topics.h
/// @brief What `help` shows first: the groups of this product's
/// commands, and the few of each that go on the one-screen overview.
///
/// `help` used to print all hundred and forty commands in the order
/// of the alphabet, which put `apply system auto` on the first screen
/// and `show status` on the fifth. The overview is by what the
/// operator is trying to do: look, change the policy, change the
/// system, apply and confirm. The framework lays it out
/// (`einheit/cli/help.h`); this file says which commands, in which
/// order, with which one line and which example.

#ifndef INCLUDE_ADAPTERS_FW_HELP_TOPICS_H_
#define INCLUDE_ADAPTERS_FW_HELP_TOPICS_H_

#include <vector>

#include "einheit/cli/command_tree.h"
#include "einheit/cli/help.h"

namespace einheit::adapters::fw {

/// The groups, in the order `help` shows them.
auto FwHelpGroups() -> std::vector<einheit::cli::help::Group>;

/// The commands with their place in `help` filled in.
///
/// Every command gets a group: the ones on the overview by name, the
/// rest by how they relate to the change pipeline (`PipelineOf`), so
/// that a command added tomorrow is listed under the right heading
/// without anybody remembering to say so. The overview's commands
/// also get their rank, their one line and their examples.
/// @param specs The adapter's commands.
/// @returns The same commands, annotated.
auto AnnotateHelp(std::vector<einheit::cli::CommandSpec> specs)
    -> std::vector<einheit::cli::CommandSpec>;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_HELP_TOPICS_H_
