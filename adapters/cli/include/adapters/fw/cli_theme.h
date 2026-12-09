/// @file cli_theme.h
/// @brief The colours einheit-f draws in.
///
/// f's CLI wears the framework's "einheit" theme, mono with signals:
/// ink and greys for everything structural, a hue only for good, warn
/// and bad. f adds its own red (`Theme::brand`): bold on the prompt's
/// `>` and on the "f" of "f firewall" in the banner, the way the
/// console's logo says f. The framework's theme has no red, so another
/// product on it (hone) gets none.
///
/// Over SSH that is RGB, dark or light. In the console's own terminal
/// (f-terminal, which sets EINHEIT_TERMINAL=web) it is plain ANSI
/// indices, because that terminal paints its sixteen colours from the
/// page's CSS: the output then is the page's colours, dark or light,
/// with f's red as bright red (9) and `bad` as red (1).
///
/// A theme picked with `theme use <name>` (psychotropic, ocean, ...)
/// is kept in ~/.einheit/state and wins over all of this; an einheit
/// one gets f's red too.
#ifndef INCLUDE_ADAPTERS_FW_CLI_THEME_H_
#define INCLUDE_ADAPTERS_FW_CLI_THEME_H_

#include <optional>
#include <string>
#include <string_view>

#include <ftxui/screen/color.hpp>

#include "einheit/cli/render/terminal_caps.h"
#include "einheit/cli/render/theme.h"

namespace einheit::adapters::fw {

/// Is this the console's terminal?
/// @param einheit_terminal The value of EINHEIT_TERMINAL, or empty.
/// @returns True for "web", what f-terminal sets.
auto IsWebTerminal(std::string_view einheit_terminal) -> bool;

/// Which of f's reds.
enum class FRedFor {
  /// On a dark terminal: the console's --c-red, #ff5a4e.
  kDark,
  /// On a light terminal: the light console's --c-red, #e0312b.
  kLight,
  /// As colour 9, bright red, which the console's terminal paints
  /// --c-red.
  kPalette,
};

/// f's red.
/// @param where What it is drawn on.
/// @returns The colour.
auto FRed(FRedFor where) -> ftxui::Color;

/// A theme by name as einheit-f draws it: the framework's, with f's
/// red added to the einheit ones. What `theme use` resolves names
/// with.
/// @param name Theme name.
/// @returns The theme, or nothing for a name nobody knows.
auto NamedFTheme(const std::string& name)
    -> std::optional<cli::render::Theme>;

/// The theme a session of einheit-f starts with.
/// @param caps What the terminal can show.
/// @param light_terminal The terminal has a light background.
/// @param web_terminal This is the console's terminal.
/// @param saved The name a `theme use` saved, if any.
/// @returns The saved theme when it names one, else the einheit theme
///   that suits the terminal, with f's red.
auto CliTheme(const cli::render::TerminalCaps& caps, bool light_terminal,
              bool web_terminal, const std::optional<std::string>& saved)
    -> cli::render::Theme;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_CLI_THEME_H_
