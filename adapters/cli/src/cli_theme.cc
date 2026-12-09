/// @file cli_theme.cc
/// @brief The colours einheit-f draws in (adapters/fw/cli_theme.h).

#include "adapters/fw/cli_theme.h"

#include <optional>
#include <string>
#include <string_view>

namespace einheit::adapters::fw {

auto IsWebTerminal(std::string_view einheit_terminal) -> bool {
  return einheit_terminal == "web";
}

auto CliTheme(const cli::render::TerminalCaps& caps, bool light_terminal,
              bool web_terminal, const std::optional<std::string>& saved)
    -> cli::render::Theme {
  if (saved) {
    if (auto named = cli::render::NamedTheme(*saved)) return *named;
  }
  return cli::render::PickEinheitTheme(caps, light_terminal,
                                       web_terminal);
}

}  // namespace einheit::adapters::fw
