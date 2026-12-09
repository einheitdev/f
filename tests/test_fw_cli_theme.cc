/// @file test_fw_cli_theme.cc
/// @brief einheit-f wears the console's palette, and a `theme use`
/// choice still wins (adapters/fw/cli_theme.h).

#include <gtest/gtest.h>

#include <optional>
#include <string>

#include "adapters/fw/cli_theme.h"
#include "einheit/cli/render/terminal_caps.h"
#include "einheit/cli/render/theme.h"

namespace {

using einheit::adapters::fw::CliTheme;
using einheit::adapters::fw::IsWebTerminal;
namespace render = einheit::cli::render;

auto Caps(render::ColorDepth depth) -> render::TerminalCaps {
  render::TerminalCaps caps;
  caps.colors = depth;
  return caps;
}

TEST(CliTheme, OnlyWebIsTheConsolesTerminal) {
  EXPECT_TRUE(IsWebTerminal("web"));
  EXPECT_FALSE(IsWebTerminal(""));
  EXPECT_FALSE(IsWebTerminal("ssh"));
  EXPECT_FALSE(IsWebTerminal("WEB "));
}

TEST(CliTheme, OverSshItIsTheConsolesPaletteInRgb) {
  const auto rgb = Caps(render::ColorDepth::TrueColor);
  const auto dark = CliTheme(rgb, false, false, std::nullopt);
  EXPECT_EQ(dark.good, render::EinheitDarkTheme().good);
  EXPECT_EQ(dark.info, render::EinheitDarkTheme().info);
  // Not the framework's default any more.
  EXPECT_NE(dark.good, render::DefaultDarkTrueColor().good);
  const auto light = CliTheme(rgb, true, false, std::nullopt);
  EXPECT_EQ(light.good, render::EinheitLightTheme().good);
  // 256 colours is RGB as far as a theme goes.
  EXPECT_EQ(CliTheme(Caps(render::ColorDepth::Ansi256), false, false,
                     std::nullopt).bad,
            render::EinheitDarkTheme().bad);
}

TEST(CliTheme, InTheConsolesTerminalItIsTheTerminalsOwnSixteen) {
  // f-terminal says xterm-256color; the page paints colours 0-15.
  for (const bool light : {false, true}) {
    const auto t = CliTheme(Caps(render::ColorDepth::Ansi256), light,
                            true, std::nullopt);
    EXPECT_EQ(render::FgAnsi(t.good), "\x1b[32m");
    EXPECT_EQ(render::FgAnsi(t.warn), "\x1b[33m");
    EXPECT_EQ(render::FgAnsi(t.bad), "\x1b[31m");
    EXPECT_EQ(render::FgAnsi(t.info), "\x1b[34m");
    EXPECT_EQ(render::FgAnsi(t.dim), "\x1b[90m");
  }
}

TEST(CliTheme, AThemeUseChoiceWins) {
  const auto rgb = Caps(render::ColorDepth::TrueColor);
  EXPECT_EQ(CliTheme(rgb, false, false, "psychotropic").good,
            render::DefaultDarkTrueColor().good);
  EXPECT_EQ(CliTheme(rgb, false, true, "ocean").good,
            render::OceanTheme().good);
  // A name this build does not know is not a reason to have none.
  EXPECT_EQ(CliTheme(rgb, false, false, "no-such-theme").good,
            render::EinheitDarkTheme().good);
}

}  // namespace
