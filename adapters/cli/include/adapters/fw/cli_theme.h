/// @file cli_theme.h
/// @brief The colours einheit-f draws in.
///
/// f's CLI wears the web console's palette, the framework's "einheit"
/// theme (einheit/cli/render/theme.h), not the framework's default.
/// Over SSH that is the console's dark or light colours as RGB. In the
/// console's own terminal (f-terminal, which sets EINHEIT_TERMINAL=web)
/// it is plain ANSI indices, because that terminal paints its sixteen
/// colours from the page's CSS: the output then is the page's colours,
/// dark or light, and follows the page when it switches.
///
/// A theme picked with `theme use <name>` (psychotropic, ocean, ...)
/// is kept in ~/.einheit/state and wins over all of this.
#ifndef INCLUDE_ADAPTERS_FW_CLI_THEME_H_
#define INCLUDE_ADAPTERS_FW_CLI_THEME_H_

#include <optional>
#include <string>
#include <string_view>

#include "einheit/cli/render/terminal_caps.h"
#include "einheit/cli/render/theme.h"

namespace einheit::adapters::fw {

/// Is this the console's terminal?
/// @param einheit_terminal The value of EINHEIT_TERMINAL, or empty.
/// @returns True for "web", what f-terminal sets.
auto IsWebTerminal(std::string_view einheit_terminal) -> bool;

/// The theme a session of einheit-f starts with.
/// @param caps What the terminal can show.
/// @param light_terminal The terminal has a light background.
/// @param web_terminal This is the console's terminal.
/// @param saved The name a `theme use` saved, if any.
/// @returns The saved theme when it names one, else the einheit theme
///   that suits the terminal.
auto CliTheme(const cli::render::TerminalCaps& caps, bool light_terminal,
              bool web_terminal, const std::optional<std::string>& saved)
    -> cli::render::Theme;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_CLI_THEME_H_
