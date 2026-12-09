/// @file test_ui_logs.cc
/// @brief Settings, Logs: the filter, the verb's flags, the rows, the
/// exports, and the page rendered.

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/logs_page.h"
#include "adapters/fw/views.h"
#include "einheit/ui/render/template_engine.h"
#include "f/confd/journal_units.h"
#include "f/sysconfig/features.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

auto Answer() -> json {
  return {{"cursor", "s=1;i=3"},
          {"entries",
           json::array(
               {{{"t", 1765200000000000LL}, {"unit", "fd"}, {"priority", 6},
                 {"pid", "7"}, {"ident", "fd"}, {"message", "first"},
                 {"cursor", "s=1;i=1"}},
                {{"t", 1765200001000000LL}, {"unit", "f-confd"},
                 {"priority", 4}, {"pid", ""}, {"ident", "f-confd"},
                 {"message", "second <b>"}, {"cursor", "s=1;i=2"}},
                {{"t", 1765200002500000LL}, {"unit", "console"},
                 {"priority", 3}, {"pid", "9"}, {"ident", "x"},
                 {"message", "third"}, {"cursor", "s=1;i=3"}}})}};
}

TEST(LogFilter, OnlyWordsThePageKnows) {
  const auto f = ParseLogFilter({"fd", "cron", "fd", "console"}, "3",
                                "24h", "boom", 100000);
  EXPECT_EQ(f.units, (std::vector<std::string>{"fd", "console"}));
  EXPECT_EQ(f.priority, 3);
  // An old address's word is the same period in the new words.
  EXPECT_EQ(f.range.from, "now-24h");
  EXPECT_TRUE(f.range.live);
  EXPECT_EQ(f.range_error, "");
  EXPECT_EQ(f.text, "boom");
  const auto d = ParseLogFilter({}, "x", "5y", "", 100000);
  EXPECT_EQ(d.priority, 6);
  EXPECT_EQ(d.range.from, "now-1h");
  EXPECT_NE(d.range_error, "");
  // The page offers exactly what f-confd allows.
  EXPECT_EQ(LogUnits().size(), ::f::confd::JournalUnits().size());
}

TEST(LogFilter, BecomesTheVerbsFlags) {
  const auto f = ParseLogFilter({"fd", "console"}, "4", "15m", "x", 10000);
  const auto flags = LogFlags(f, 10000, 500, "s=c");
  EXPECT_EQ(flags.at("units"), "fd,console");
  EXPECT_EQ(flags.at("priority"), "4");
  EXPECT_EQ(flags.at("since"), "9100");
  EXPECT_EQ(flags.at("text"), "x");
  EXPECT_EQ(flags.at("after"), "s=c");
  EXPECT_EQ(flags.at("limit"), "500");
  // A live period has no end, and keeps its length as time goes on.
  EXPECT_FALSE(flags.contains("until"));
  EXPECT_EQ(LogFlags(f, 10060, 500, "").at("since"), "9160");
  EXPECT_FALSE(LogFlags(ParseLogFilter({}, "", "", "", 7200), 7200, 1, "")
                   .contains("units"));
}

// A terminal's order: the oldest at the top, the newest last, where the
// page is scrolled to and where a new line is appended.
TEST(LogRows, OldestFirstWithTheirUrgency) {
  const auto rows = LogRows(Answer());
  ASSERT_EQ(rows.size(), 3U);
  EXPECT_EQ(rows[0]["message"], "first");
  EXPECT_EQ(rows[0]["state"], "");
  EXPECT_EQ(rows[0]["ts"], 1765200000);
  EXPECT_EQ(rows[1]["state"], "warn");
  EXPECT_EQ(rows[2]["message"], "third");
  EXPECT_EQ(rows[2]["state"], "bad");
  EXPECT_EQ(rows[2]["word"], "err");
  for (std::size_t i = 1; i < rows.size(); ++i) {
    EXPECT_LT(rows[i - 1]["us"].get<int64_t>(), rows[i]["us"].get<int64_t>())
        << "row " << i;
  }
  EXPECT_TRUE(LogRows(json::object()).empty());
}

TEST(LogExport, TextAndJsonLinesOldestFirst) {
  const auto text = LogExport(Answer(), "text");
  EXPECT_EQ(text.substr(0, text.find('\n')),
            "2025-12-08T13:20:00.000000Z fd[7] info: first");
  EXPECT_NE(text.find("2025-12-08T13:20:02.500000Z console[9] err: third"),
            std::string::npos);
  const auto lines = LogExport(Answer(), "json");
  const auto first = json::parse(lines.substr(0, lines.find('\n')));
  EXPECT_EQ(first["message"], "first");
  EXPECT_EQ(first["priority"], "info");
  EXPECT_FALSE(first.contains("cursor"));
}

TEST(LogsPage, RendersRowsEscapedAndTheFilter) {
  ui::render::TemplateEngineConfig cfg;
  cfg.search_paths = {FW_TEMPLATES_DIR, FW_FRAMEWORK_TEMPLATES_DIR};
  ui::render::TemplateEngine eng(std::move(cfg));
  auto data = LogsView(ParseLogFilter({"fd"}, "4", "24h", "boom"),
                       Answer(), "");
  data["allow"] = ConsoleAllowJson(::f::sysconfig::FeatureSet());
  const auto html = eng.Render("fw/logs", data);
  ASSERT_TRUE(html.has_value()) << html.error().message;
  EXPECT_NE(html->find("second &lt;b&gt;"), std::string::npos);
  EXPECT_EQ(html->find("second <b>"), std::string::npos);
  EXPECT_NE(html->find("value=\"fd\" selected"), std::string::npos);
  EXPECT_NE(html->find("value=\"boom\""), std::string::npos);
  EXPECT_NE(html->find("data-cursor=\"s=1;i=3\""), std::string::npos);
  // The page draws them as the rows say: the newest last.
  EXPECT_LT(html->find(">first<"), html->find(">third<"));
  // The lines are their own scroller, with the way back to the newest.
  EXPECT_NE(html->find("id=\"logs-scroll\""), std::string::npos);
  EXPECT_NE(html->find("id=\"logs-jump\""), std::string::npos);
  auto err = LogsView(ParseLogFilter({}, "", "", ""), json::object(),
                      "f-confd is not answering");
  err["allow"] = data["allow"];
  const auto down = eng.Render("fw/logs", err);
  ASSERT_TRUE(down.has_value());
  EXPECT_NE(down->find("f-confd is not answering"), std::string::npos);
}

TEST(LogsPage, ThePickerIsToldThePeriodAndWhatTheJournalKeeps) {
  ui::render::TemplateEngineConfig cfg;
  cfg.search_paths = {FW_TEMPLATES_DIR, FW_FRAMEWORK_TEMPLATES_DIR};
  ui::render::TemplateEngine eng(std::move(cfg));
  auto f = ParseLogFilter({"fd"}, "4", "24h", "boom", 1796823000);
  f.journal_days = 30;
  auto data = LogsView(f, Answer(), "", 1796823000);
  data["allow"] = ConsoleAllowJson(::f::sysconfig::FeatureSet());
  const auto html = eng.Render("fw/logs", data);
  ASSERT_TRUE(html.has_value()) << html.error().message;
  // The marker: the period, the days the journal keeps, and no
  // segmented range control any more.
  EXPECT_NE(html->find("data-timerange"), std::string::npos);
  EXPECT_NE(html->find("data-from=\"now-24h\" data-to=\"now\""),
            std::string::npos);
  EXPECT_NE(html->find("data-oldest=\"1794231000\""), std::string::npos);
  EXPECT_NE(html->find("The journal keeps a line for 30 days"),
            std::string::npos);
  EXPECT_NE(html->find(">Last 24 hours<"), std::string::npos);
  EXPECT_EQ(html->find("data-seg=\"range\""), std::string::npos);
  // What the address said and the box could not read: why, for the
  // trigger to say.
  auto bad = LogsView(ParseLogFilter({}, "", "", "", 1796823000, "soon"),
                      Answer(), "", 1796823000);
  EXPECT_NE(bad["tr"]["error"].get<std::string>().find("soon"),
            std::string::npos);
  EXPECT_EQ(bad["tr"]["from"], "now-1h");
}

TEST(LogFilter, AnAbsolutePeriodBecomesSinceAndUntil) {
  // 2026-12-09T09:00:00Z to 10:00, asked at 13:30.
  const auto f =
      ParseLogFilter({}, "", "", "", 1796823000, "2026-12-09T09:00:00Z",
                     "2026-12-09T10:00:00Z");
  EXPECT_EQ(f.range_error, "");
  EXPECT_FALSE(f.range.live);
  const auto flags = LogFlags(f, 1796823000, 500, "");
  EXPECT_EQ(flags.at("since"), "1796806800");
  EXPECT_EQ(flags.at("until"), "1796810400");
  // Relative ends: now-2h to now-1h is a period that ended.
  const auto rel =
      ParseLogFilter({}, "", "", "", 1796823000, "now-2h", "now-1h");
  EXPECT_EQ(LogFlags(rel, 1796823000, 5, "").at("until"), "1796819400");
  // Refused, with why: the default, the last hour.
  for (const auto& [from, to] :
       std::vector<std::pair<std::string, std::string>>{
           {"2026-12-09T10:00:00Z", "2026-12-09T09:00:00Z"},
           {"tomorrow", ""},
           {"2027-01-01T00:00:00Z", ""},
           {"", "now-1h"}}) {
    const auto bad = ParseLogFilter({}, "", "", "", 1796823000, from, to);
    EXPECT_NE(bad.range_error, "") << from << " " << to;
    EXPECT_EQ(bad.range.from, "now-1h");
  }
  // The end in the future: pulled back to now, and live.
  const auto ahead = ParseLogFilter({}, "", "", "", 1796823000, "now-3h",
                                    "2027-01-01T00:00:00Z");
  EXPECT_EQ(ahead.range_error, "");
  EXPECT_TRUE(ahead.range.live);
}

}  // namespace
}  // namespace einheit::adapters::fw
