/// @file editors.h
/// @brief The editors `edit` may run, by the name `set editor` takes.
///
/// The editor is part of the system configuration (`editor:` in
/// system.yaml), and what it names is a word from this list, never a
/// command. The list maps each word to one absolute path, so neither
/// the configuration nor the environment can make `einheit-f` (which
/// runs as root) execute a program of its choosing: the worst a wrong
/// value can do is name an editor that is not installed, and that is
/// said, with the package that has it.
///
/// What each one is started with, and the sandbox it runs in from the
/// console's terminal, is the CLI's business
/// (adapters/fw/policy_editor.h).

#ifndef INCLUDE_F_SYSCONFIG_EDITORS_H_
#define INCLUDE_F_SYSCONFIG_EDITORS_H_

#include <span>
#include <string>
#include <string_view>

namespace f::sysconfig {

/// One editor `set editor` accepts.
struct EditorSpec {
  /// The word in system.yaml and on the command line.
  std::string_view name;
  /// The program, always this path.
  std::string_view path;
  /// The Debian package that installs `path`.
  std::string_view package;
};

/// Every editor, in the order they are offered.
auto Editors() -> std::span<const EditorSpec>;

/// The editor called `name`, or nullptr.
auto FindEditor(std::string_view name) -> const EditorSpec*;

/// The names, comma separated, for a message.
auto EditorNames() -> std::string;

}  // namespace f::sysconfig

#endif  // INCLUDE_F_SYSCONFIG_EDITORS_H_
