/// @file test_fw_log_explorer.cc
/// @brief `log explore`'s decisions: following, pausing, the window,
/// search, the menus and the time prompt (adapters/fw/log_explorer.h).

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/log_explorer.h"

namespace {

using json = nlohmann::json;
namespace fw = einheit::adapters::fw;

constexpr int64_t kT = 1796825002;

auto Entry(int i, const std::string& message, int priority = 6) -> json {
  return {{"t", (kT + i) * 1000000},
          {"unit", "fd"},
          {"priority", priority},
          {"pid", "7"},
          {"ident", "fd"},
          {"message", message},
          {"cursor", "c" + std::to_string(i)}};
}

auto Answer(int from, int to) -> json {
  json entries = json::array();
  for (int i = from; i < to; ++i) {
    entries.push_back(Entry(i, "line " + std::to_string(i)));
  }
  return {{"entries", entries},
          {"cursor", to > from ? "c" + std::to_string(to - 1) : ""}};
}

auto FakeParse(std::string_view text, int64_t now, int64_t)
    -> std::expected<int64_t, std::string> {
  if (text == "1h") return now - 3600;
  if (text == "now") return now;
  return std::unexpected("not a time");
}

auto Key(fw::LogExplorerModel& m, std::string_view k) -> fw::ExploreAction {
  return fw::ExploreKey(m, k, kT, 0, FakeParse);
}

auto Type(fw::LogExplorerModel& m, const std::string& text) -> void {
  for (const char c : text) Key(m, std::string(1, c));
}

auto Opened(int lines) -> fw::LogExplorerModel {
  auto m = fw::NewLogExplorer({}, {}, kT);
  m.page = 10;
  fw::ExploreReplace(m, Answer(0, lines));
  return m;
}

TEST(LogExplorer, OpensAtTheBottomFollowing) {
  auto m = Opened(50);
  EXPECT_EQ(m.selected, 49U);
  EXPECT_TRUE(m.following);
  EXPECT_EQ(m.cursor, "c49");
  EXPECT_EQ(fw::ExploreWindow(m), 40U);
}

TEST(LogExplorer, NewLinesAreFollowedAtTheBottom) {
  auto m = Opened(50);
  fw::ExploreAppend(m, Answer(50, 53));
  EXPECT_EQ(m.selected, 52U);
  EXPECT_EQ(m.unseen, 0U);
  EXPECT_EQ(m.cursor, "c52");
  EXPECT_EQ(fw::ExploreWindow(m), 43U);
}

TEST(LogExplorer, ScrollingUpPausesAndCountsWhatArrives) {
  auto m = Opened(50);
  Key(m, "up");
  EXPECT_FALSE(m.following);
  EXPECT_EQ(m.selected, 48U);
  fw::ExploreAppend(m, Answer(50, 54));
  EXPECT_EQ(m.selected, 48U);
  EXPECT_EQ(m.unseen, 4U);
  EXPECT_NE(fw::ExploreStatusLine(m).find("4 new"), std::string::npos)
      << fw::ExploreStatusLine(m);
  // End goes back and follows again.
  Key(m, "end");
  EXPECT_TRUE(m.following);
  EXPECT_EQ(m.selected, 53U);
  EXPECT_EQ(m.unseen, 0U);
  EXPECT_NE(fw::ExploreStatusLine(m).find("following"),
            std::string::npos);
}

TEST(LogExplorer, ReachingTheBottomByHandFollowsToo) {
  auto m = Opened(50);
  Key(m, "pgup");
  EXPECT_EQ(m.selected, 39U);
  fw::ExploreAppend(m, Answer(50, 51));
  Key(m, "pgdn");
  Key(m, "pgdn");
  EXPECT_EQ(m.selected, 50U);
  EXPECT_TRUE(m.following);
  EXPECT_EQ(m.unseen, 0U);
}

TEST(LogExplorer, TheWindowKeepsTheSelectionOnScreen) {
  auto m = Opened(50);
  Key(m, "home");
  EXPECT_EQ(m.selected, 0U);
  EXPECT_EQ(fw::ExploreWindow(m), 0U);
  for (int i = 0; i < 12; ++i) Key(m, "down");
  EXPECT_EQ(m.selected, 12U);
  EXPECT_EQ(fw::ExploreWindow(m), 3U);
  Key(m, "up");
  EXPECT_EQ(fw::ExploreWindow(m), 3U);
  for (int i = 0; i < 5; ++i) Key(m, "k");
  EXPECT_EQ(m.selected, 6U);
  EXPECT_EQ(fw::ExploreWindow(m), 3U);
  for (int i = 0; i < 4; ++i) Key(m, "k");
  EXPECT_EQ(fw::ExploreWindow(m), 2U);
}

TEST(LogExplorer, HeldToTheMostTheOldestGoingFirst) {
  auto m = Opened(10);
  Key(m, "home");
  Key(m, "down");
  ASSERT_EQ(m.selected, 1U);
  fw::ExploreAppend(m, Answer(10, 10 + static_cast<int>(fw::kExploreMost)));
  EXPECT_EQ(m.entries.size(), fw::kExploreMost);
  EXPECT_EQ(m.entries.front()["message"], "line 10");
  // The selected line was dropped; the selection stays at the top.
  EXPECT_EQ(m.selected, 0U);
  EXPECT_EQ(m.unseen, fw::kExploreMost);
}

TEST(LogExplorer, SearchGoesUpwardsAndRoundTheTop) {
  auto m = fw::NewLogExplorer({}, {}, kT);
  m.page = 10;
  json a = {{"entries",
             {Entry(0, "DHCP lease"), Entry(1, "other"),
              Entry(2, "lease renewed"), Entry(3, "other"),
              Entry(4, "nothing")}},
            {"cursor", "c4"}};
  fw::ExploreReplace(m, a);
  Key(m, "/");
  EXPECT_EQ(m.mode, fw::ExploreMode::kSearch);
  Type(m, "LEASE");
  EXPECT_EQ(fw::ExploreStatusLine(m), "/LEASE");
  Key(m, "enter");
  EXPECT_EQ(m.mode, fw::ExploreMode::kList);
  EXPECT_EQ(m.search, "LEASE");
  EXPECT_EQ(m.selected, 2U);
  EXPECT_FALSE(m.following);
  EXPECT_TRUE(fw::ExploreMatches(m, 0));
  EXPECT_FALSE(fw::ExploreMatches(m, 1));
  Key(m, "n");
  EXPECT_EQ(m.selected, 0U);
  Key(m, "n");
  EXPECT_EQ(m.selected, 2U);
  EXPECT_NE(m.status.find("round the top"), std::string::npos);
  Key(m, "N");
  EXPECT_EQ(m.selected, 0U);
  EXPECT_NE(m.status.find("round the bottom"), std::string::npos);
  // Esc clears it; n then says there is none.
  Key(m, "esc");
  EXPECT_TRUE(m.search.empty());
  Key(m, "n");
  EXPECT_NE(m.status.find("no search"), std::string::npos);
}

TEST(LogExplorer, ASearchThatMatchesNothingSaysSo) {
  auto m = Opened(5);
  fw::ExploreSetSearch(m, "absent");
  EXPECT_EQ(m.selected, 4U);
  EXPECT_NE(m.status.find("is in no line"), std::string::npos);
}

TEST(LogExplorer, MatchSpansAnyCase) {
  using Spans = std::vector<std::pair<std::size_t, std::size_t>>;
  EXPECT_EQ(fw::MatchSpans("Lease lease LEASE", "lease"),
            (Spans{{0, 5}, {6, 11}, {12, 17}}));
  EXPECT_TRUE(fw::MatchSpans("x", "").empty());
}

TEST(LogExplorer, ThePromptEditsAndEscapeCancels) {
  auto m = Opened(5);
  Key(m, "/");
  Type(m, "abc");
  Key(m, "backspace");
  EXPECT_EQ(m.input, "ab");
  // A key's word is not typed text.
  Key(m, "up");
  EXPECT_EQ(m.input, "ab");
  Key(m, "esc");
  EXPECT_EQ(m.mode, fw::ExploreMode::kList);
  EXPECT_TRUE(m.search.empty());
  // A UTF-8 character goes back whole.
  Key(m, "/");
  Key(m, "\xc3\xa4");
  Key(m, "backspace");
  EXPECT_TRUE(m.input.empty());
}

TEST(LogExplorer, UnitsAreTickedAndAppliedInTheListsOrder) {
  auto m = Opened(5);
  Key(m, "u");
  EXPECT_EQ(m.mode, fw::ExploreMode::kUnits);
  // fd is first, f-confd second, dnsmasq fourth.
  Key(m, "down");
  Key(m, " ");
  Key(m, "down");
  Key(m, "down");
  Key(m, " ");
  Key(m, "up");
  Key(m, "up");
  Key(m, "up");
  Key(m, "x");
  EXPECT_EQ(Key(m, "enter"), fw::ExploreAction::kRequery);
  EXPECT_EQ(m.filter.units,
            (std::vector<std::string>{"fd", "f-confd", "dnsmasq"}));
  EXPECT_EQ(fw::ExploreQueryFlags(m).at("units"), "fd,f-confd,dnsmasq");
  // `a` is all of them, which names none.
  Key(m, "u");
  Key(m, "a");
  EXPECT_EQ(Key(m, "enter"), fw::ExploreAction::kRequery);
  EXPECT_TRUE(m.filter.units.empty());
  // Nothing changed, nothing asked.
  Key(m, "u");
  EXPECT_EQ(Key(m, "enter"), fw::ExploreAction::kNone);
  Key(m, "u");
  Key(m, " ");
  EXPECT_EQ(Key(m, "esc"), fw::ExploreAction::kNone);
  EXPECT_TRUE(m.filter.units.empty());
}

TEST(LogExplorer, ThePriorityMenuStartsOnTheCurrentOne) {
  auto m = Opened(5);
  Key(m, "p");
  EXPECT_EQ(m.menu, 6U);
  Key(m, "up");
  Key(m, "up");
  EXPECT_EQ(Key(m, "enter"), fw::ExploreAction::kRequery);
  EXPECT_EQ(m.filter.priority, 4);
  EXPECT_EQ(fw::ExploreQueryFlags(m).at("priority"), "4");
  Key(m, "p");
  Key(m, "3");
  EXPECT_EQ(Key(m, "enter"), fw::ExploreAction::kRequery);
  EXPECT_EQ(m.filter.priority, 3);
}

TEST(LogExplorer, TheTimeRangeIsReadByTheParser) {
  auto m = Opened(5);
  Key(m, "t");
  Type(m, "1h until now");
  EXPECT_EQ(Key(m, "enter"), fw::ExploreAction::kRequery);
  EXPECT_EQ(m.filter.since, "1h");
  EXPECT_EQ(m.filter.until, "now");
  EXPECT_EQ(m.period.since_s, kT - 3600);
  EXPECT_EQ(m.period.until_s, kT);
  const auto f = fw::ExploreQueryFlags(m);
  EXPECT_EQ(f.at("since"), std::to_string(kT - 3600));
  EXPECT_EQ(f.at("until"), std::to_string(kT));
  // The prompt opens on what is set.
  Key(m, "t");
  EXPECT_EQ(m.input, "1h until now");
  Key(m, "esc");
  // One that does not read changes nothing and says why.
  Key(m, "t");
  for (int i = 0; i < 20; ++i) Key(m, "backspace");
  Type(m, "soon");
  EXPECT_EQ(Key(m, "enter"), fw::ExploreAction::kNone);
  EXPECT_EQ(m.filter.since, "1h");
  EXPECT_EQ(m.status, "since: not a time");
  // Empty is any time.
  Key(m, "t");
  for (int i = 0; i < 20; ++i) Key(m, "backspace");
  EXPECT_EQ(Key(m, "enter"), fw::ExploreAction::kRequery);
  EXPECT_TRUE(m.filter.since.empty());
  EXPECT_EQ(fw::ExploreQueryFlags(m).count("since"), 0U);
}

TEST(LogExplorer, TheQueryAndThePoll) {
  auto r = fw::ParseLogArgs({"fd", "grep", "boom"});
  ASSERT_TRUE(r.has_value());
  auto m = fw::NewLogExplorer(*r, {}, kT);
  auto q = fw::ExploreQueryFlags(m);
  EXPECT_EQ(q.at("limit"), "1000");
  EXPECT_EQ(q.at("text"), "boom");
  // Nothing yet: new is what is newer than the opening.
  auto p = fw::ExplorePollFlags(m);
  EXPECT_EQ(p.at("since"), std::to_string(kT));
  EXPECT_EQ(p.count("after"), 0U);
  fw::ExploreReplace(m, Answer(0, 3));
  p = fw::ExplorePollFlags(m);
  EXPECT_EQ(p.at("after"), "c2");
  EXPECT_EQ(p.count("since"), 0U);
  EXPECT_EQ(p.at("units"), "fd");
  // `lines` given is what is loaded.
  auto lines = fw::ParseLogArgs({"lines", "20"});
  EXPECT_EQ(fw::ExploreQueryFlags(fw::NewLogExplorer(*lines, {}, kT))
                .at("limit"),
            "20");
}

TEST(LogExplorer, EnterShowsTheLineWholeWithItsFields) {
  auto m = Opened(3);
  EXPECT_EQ(Key(m, "enter"), fw::ExploreAction::kNone);
  EXPECT_EQ(m.mode, fw::ExploreMode::kDetail);
  fw::LogStyle style;
  style.calendar = [](int64_t t) {
    const auto tt = static_cast<std::time_t>(t);
    std::tm tm{};
    ::gmtime_r(&tt, &tm);
    return tm;
  };
  const auto d = fw::ExploreDetail(m, style);
  ASSERT_EQ(d.size(), 8U);
  EXPECT_EQ(d[0], (std::pair<std::string, std::string>{
                      "time", "Dec 09 14:03:24"}));
  EXPECT_EQ(d[1].second, "2026-12-09T14:03:24.000000Z");
  EXPECT_EQ(d[3].second, "info (6)");
  EXPECT_EQ(d[6].second, "c2");
  EXPECT_EQ(d.back(), (std::pair<std::string, std::string>{
                          "message", "line 2"}));
  // Up shows the line before without leaving.
  Key(m, "up");
  EXPECT_EQ(m.mode, fw::ExploreMode::kDetail);
  EXPECT_EQ(fw::ExploreDetail(m, style).back().second, "line 1");
  Key(m, "esc");
  EXPECT_EQ(m.mode, fw::ExploreMode::kList);
}

TEST(LogExplorer, QQuitsFromTheListOnly) {
  auto m = Opened(3);
  Key(m, "/");
  EXPECT_EQ(Key(m, "q"), fw::ExploreAction::kNone);
  EXPECT_EQ(m.input, "q");
  Key(m, "esc");
  EXPECT_EQ(Key(m, "q"), fw::ExploreAction::kQuit);
  EXPECT_EQ(Key(m, "ctrl-c"), fw::ExploreAction::kQuit);
}

TEST(LogExplorer, AnEmptyJournalAndAFailure) {
  auto m = fw::NewLogExplorer({}, {}, kT);
  fw::ExploreReplace(m, json{{"entries", json::array()}});
  EXPECT_TRUE(m.following);
  Key(m, "up");
  Key(m, "enter");
  EXPECT_EQ(m.mode, fw::ExploreMode::kList);
  m.error = "f-confd is not answering";
  EXPECT_NE(fw::ExploreStatusLine(m).find("did not answer"),
            std::string::npos);
  fw::ExploreAppend(m, Answer(0, 1));
  EXPECT_TRUE(m.error.empty());
  EXPECT_EQ(m.selected, 0U);
}

TEST(LogExplorer, TheTitleSaysTheFilter) {
  auto r = fw::ParseLogArgs({"fd", "sshd", "priority", "warning", "grep",
                             "x", "since", "1h"});
  auto m = fw::NewLogExplorer(*r, {}, kT);
  fw::ExploreReplace(m, Answer(0, 2));
  EXPECT_EQ(fw::ExploreTitle(m, kT),
            "log: fd, sshd; warning and more urgent; containing \"x\"; "
            "2 lines");
  // The period as the console says it, and the zone.
  m.period = {.since_s = kT - 3600};
  EXPECT_EQ(fw::ExploreTitle(m, kT, "CET"),
            "log: fd, sshd; warning and more urgent; containing \"x\"; "
            "Last 1 hour; 2 lines; times in CET");
}

}  // namespace
