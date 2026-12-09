/// @file test_ui_log_parity.cc
/// @brief The console's Settings, Logs and the CLI's `show log` ask the
/// same question the same way and write an export the same way.
///
/// Both read f-confd's `journal` verb. If the flags one sends for a
/// filter differ from the other's for the same filter, the two show
/// different lines for one question, which is what this holds them
/// against; and a JSON line written by one is the line the other's
/// export writes.

#include <gtest/gtest.h>

#include <string>

#include <nlohmann/json.hpp>

#include "adapters/fw/log_view.h"
#include "adapters/fw/logs_page.h"

namespace {

using json = nlohmann::json;
namespace fw = einheit::adapters::fw;

constexpr int64_t kNow = 1796825002;

auto Answer() -> json {
  return {{"cursor", "s=1;i=3"},
          {"entries",
           json::array(
               {{{"t", 1796825000000000LL}, {"unit", "fd"}, {"priority", 6},
                 {"pid", "7"}, {"ident", "fd"}, {"message", "first"},
                 {"cursor", "s=1;i=1"}},
                {{"t", 1796825001000001LL}, {"unit", "f-confd"},
                 {"priority", 4}, {"pid", ""}, {"ident", "f-confd"},
                 {"message", "second \"quoted\" \xc3\xa4"},
                 {"cursor", "s=1;i=2"}},
                {{"t", 1796825002500000LL}, {"unit", "console"},
                 {"priority", 3}, {"pid", "9"}, {"ident", "x"},
                 {"message", "third"}, {"cursor", "s=1;i=3"}}})}};
}

TEST(LogParity, TheSameFilterIsTheSameFlags) {
  const auto page = fw::ParseLogFilter({"fd", "dnsmasq"}, "4", "1h", "lease");
  const auto console = fw::LogFlags(page, kNow, 500, "s=1;i=2");

  auto cli = fw::ParseLogArgs(
      {"fd", "dnsmasq", "priority", "warning", "grep", "lease"});
  ASSERT_TRUE(cli.has_value());
  const auto flags = fw::LogJournalFlags(
      *cli, {.since_s = kNow - 3600}, 500, "s=1;i=2");
  EXPECT_EQ(console.size(), flags.size());
  for (const auto& [k, v] : console) {
    ASSERT_TRUE(flags.contains(k)) << k;
    EXPECT_EQ(flags.at(k), v) << k;
  }
}

TEST(LogParity, TheDefaultIsTheConsolesDefault) {
  const auto console =
      fw::LogFlags(fw::ParseLogFilter({}, "", "1h", ""), kNow, 500, "");
  const auto flags = fw::LogJournalFlags(fw::LogRequest{},
                                         {.since_s = kNow - 3600}, 500);
  EXPECT_EQ(console.count("units"), flags.count("units"));
  EXPECT_EQ(console.at("priority"), flags.at("priority"));
}

TEST(LogParity, AJsonLineIsTheConsolesExportLine) {
  std::string cli;
  for (const auto& e : Answer()["entries"]) {
    cli += fw::LogJsonLine(e) + "\n";
  }
  EXPECT_EQ(cli, fw::LogExport(Answer(), "json"));
}

TEST(LogParity, PriorityWordsAreTheConsoles) {
  for (int p = 0; p <= 7; ++p) {
    EXPECT_EQ(fw::LogPriorityWord(p), fw::PriorityWord(p)) << p;
  }
}

}  // namespace
