/// @file test_ui_logs.cc
/// @brief Settings, Logs: the filter, the verb's flags, the rows, the
/// exports, and the page rendered.

#include <cstddef>
#include <cstdint>
#include <string>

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
  const auto f =
      ParseLogFilter({"fd", "cron", "fd", "console"}, "3", "24h", "boom");
  EXPECT_EQ(f.units, (std::vector<std::string>{"fd", "console"}));
  EXPECT_EQ(f.priority, 3);
  EXPECT_EQ(f.range, "24h");
  EXPECT_EQ(f.text, "boom");
  const auto d = ParseLogFilter({}, "x", "1y", "");
  EXPECT_EQ(d.priority, 6);
  EXPECT_EQ(d.range, "1h");
  // The page offers exactly what f-confd allows.
  EXPECT_EQ(LogUnits().size(), ::f::confd::JournalUnits().size());
}

TEST(LogFilter, BecomesTheVerbsFlags) {
  const auto f = ParseLogFilter({"fd", "console"}, "4", "15m", "x");
  const auto flags = LogFlags(f, 10000, 500, "s=c");
  EXPECT_EQ(flags.at("units"), "fd,console");
  EXPECT_EQ(flags.at("priority"), "4");
  EXPECT_EQ(flags.at("since"), "9100");
  EXPECT_EQ(flags.at("text"), "x");
  EXPECT_EQ(flags.at("after"), "s=c");
  EXPECT_EQ(flags.at("limit"), "500");
  EXPECT_FALSE(LogFlags(ParseLogFilter({}, "", "", ""), 0, 1, "")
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

}  // namespace
}  // namespace einheit::adapters::fw
