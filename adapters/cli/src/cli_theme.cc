/// @file cli_theme.cc
/// @brief The colours einheit-f draws in (adapters/fw/cli_theme.h).

#include "adapters/fw/cli_theme.h"

#include <cctype>
#include <optional>
#include <string>
#include <string_view>

namespace einheit::adapters::fw {
namespace {

auto Lower(std::string s) -> std::string {
  for (auto& c : s) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return s;
}

}  // namespace

auto IsWebTerminal(std::string_view einheit_terminal) -> bool {
  return einheit_terminal == "web";
}

auto FRed(FRedFor where) -> ftxui::Color {
  switch (where) {
    case FRedFor::kDark:
      return ftxui::Color::RGB(0xFF, 0x5A, 0x4E);
    case FRedFor::kLight:
      return ftxui::Color::RGB(0xE0, 0x31, 0x2B);
    case FRedFor::kPalette:
      break;
  }
  return ftxui::Color::RedLight;
}

auto NamedFTheme(const std::string& name)
    -> std::optional<cli::render::Theme> {
  auto theme = cli::render::NamedTheme(name);
  const auto n = Lower(name);
  if (!theme || !n.starts_with("einheit")) return theme;
  theme->brand = FRed(n == "einheit-light"  ? FRedFor::kLight
                      : n == "einheit-ansi" ? FRedFor::kPalette
                                            : FRedFor::kDark);
  return theme;
}

auto CliTheme(const cli::render::TerminalCaps& caps, bool light_terminal,
              bool web_terminal, const std::optional<std::string>& saved)
    -> cli::render::Theme {
  if (saved) {
    if (auto named = NamedFTheme(*saved)) return *named;
  }
  auto theme = cli::render::PickEinheitTheme(caps, light_terminal,
                                             web_terminal);
  const bool rgb = !caps.force_plain &&
                   (caps.colors == cli::render::ColorDepth::TrueColor ||
                    caps.colors == cli::render::ColorDepth::Ansi256);
  theme.brand = FRed(web_terminal || !rgb ? FRedFor::kPalette
                     : light_terminal     ? FRedFor::kLight
                                          : FRedFor::kDark);
  return theme;
}

}  // namespace einheit::adapters::fw
