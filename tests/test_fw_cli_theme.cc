/// @file test_fw_cli_theme.cc
/// @brief einheit-f wears the framework's einheit theme with f's red
/// added, and a `theme use` choice still wins
/// (adapters/fw/cli_theme.h).

#include <gtest/gtest.h>

#include <optional>
#include <string>

#include "adapters/fw/cli_theme.h"
#include "einheit/cli/render/terminal_caps.h"
#include "einheit/cli/render/theme.h"

namespace {

using einheit::adapters::fw::CliTheme;
using einheit::adapters::fw::FRed;
using einheit::adapters::fw::FRedFor;
using einheit::adapters::fw::IsWebTerminal;
using einheit::adapters::fw::NamedFTheme;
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

TEST(CliTheme, FRedIsTheConsolesRed) {
  EXPECT_EQ(FRed(FRedFor::kDark), ftxui::Color::RGB(0xFF, 0x5A, 0x4E));
  EXPECT_EQ(FRed(FRedFor::kLight), ftxui::Color::RGB(0xE0, 0x31, 0x2B));
  EXPECT_EQ(FRed(FRedFor::kPalette), ftxui::Color::RedLight);
}

TEST(CliTheme, OverSshItIsMonoWithSignalsAndFsRed) {
  const auto rgb = Caps(render::ColorDepth::TrueColor);
  const auto dark = CliTheme(rgb, false, false, std::nullopt);
  EXPECT_EQ(dark.dim, render::EinheitDarkTheme().dim);
  EXPECT_EQ(dark.good, render::EinheitDarkTheme().good);
  EXPECT_EQ(dark.brand, FRed(FRedFor::kDark));
  // Not the framework's default.
  EXPECT_NE(dark.good, render::DefaultDarkTrueColor().good);
  const auto light = CliTheme(rgb, true, false, std::nullopt);
  EXPECT_EQ(light.dim, render::EinheitLightTheme().dim);
  EXPECT_EQ(light.brand, FRed(FRedFor::kLight));
  // 256 colours is RGB as far as a theme goes.
  EXPECT_EQ(CliTheme(Caps(render::ColorDepth::Ansi256), false, false,
                     std::nullopt).brand,
            FRed(FRedFor::kDark));
  // Sixteen colours of the terminal's own: bright red.
  EXPECT_EQ(CliTheme(Caps(render::ColorDepth::Ansi16), false, false,
                     std::nullopt).brand,
            ftxui::Color::RedLight);
}

TEST(CliTheme, InTheConsolesTerminalItIsTheTerminalsOwnSixteen) {
  // f-terminal says xterm-256color; the page paints colours 0-15.
  for (const bool light : {false, true}) {
    const auto t = CliTheme(Caps(render::ColorDepth::Ansi256), light,
                            true, std::nullopt);
    EXPECT_EQ(render::FgAnsi(t.good), "\x1b[32m");
    EXPECT_EQ(render::FgAnsi(t.warn), "\x1b[33m");
    EXPECT_EQ(render::FgAnsi(t.bad), "\x1b[31m");
    EXPECT_EQ(render::FgAnsi(t.info), "\x1b[37m");
    EXPECT_EQ(render::FgAnsi(t.dim), "\x1b[90m");
    EXPECT_EQ(render::FgAnsi(t.border), "\x1b[30m");
    // f's red is bright red, which the drawer paints --c-red; `bad`
    // is red, its --c-red-text.
    ASSERT_TRUE(t.brand.has_value());
    EXPECT_EQ(render::FgAnsi(*t.brand), "\x1b[91m");
  }
}

TEST(CliTheme, EinheitThemesByNameGetFsRedAndTheOthersDoNot) {
  EXPECT_EQ(NamedFTheme("einheit")->brand, FRed(FRedFor::kDark));
  EXPECT_EQ(NamedFTheme("EINHEIT-DARK")->brand, FRed(FRedFor::kDark));
  EXPECT_EQ(NamedFTheme("einheit-light")->brand, FRed(FRedFor::kLight));
  EXPECT_EQ(NamedFTheme("einheit-ansi")->brand, FRed(FRedFor::kPalette));
  EXPECT_FALSE(NamedFTheme("psychotropic")->brand.has_value());
  EXPECT_FALSE(NamedFTheme("no-such-theme").has_value());
  // The framework's own einheit theme stays without red.
  EXPECT_FALSE(render::NamedTheme("einheit")->brand.has_value());
}

TEST(CliTheme, AThemeUseChoiceWins) {
  const auto rgb = Caps(render::ColorDepth::TrueColor);
  EXPECT_EQ(CliTheme(rgb, false, false, "psychotropic").good,
            render::DefaultDarkTrueColor().good);
  EXPECT_FALSE(CliTheme(rgb, false, false, "psychotropic").brand);
  EXPECT_EQ(CliTheme(rgb, false, true, "ocean").good,
            render::OceanTheme().good);
  EXPECT_EQ(CliTheme(rgb, false, false, "einheit-light").brand,
            FRed(FRedFor::kLight));
  // A name this build does not know is not a reason to have none.
  EXPECT_EQ(CliTheme(rgb, false, false, "no-such-theme").dim,
            render::EinheitDarkTheme().dim);
}

}  // namespace
