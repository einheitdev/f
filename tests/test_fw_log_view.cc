/// @file test_fw_log_view.cc
/// @brief `show log`'s grammar, the flags it asks the journal with,
/// how a line is drawn, and following, without a terminal or a daemon
/// (adapters/fw/log_view.h).

#include <gtest/gtest.h>

#include <chrono>
#include <deque>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/log_view.h"
#include "adapters/fw/time_range.h"
#include "einheit/cli/render/theme.h"

namespace {

using json = nlohmann::json;
namespace fw = einheit::adapters::fw;
namespace render = einheit::cli::render;

auto Args(std::initializer_list<const char*> words)
    -> std::vector<std::string> {
  return {words.begin(), words.end()};
}

auto Parse(std::initializer_list<const char*> words) -> fw::LogRequest {
  auto r = fw::ParseLogArgs(Args(words));
  EXPECT_TRUE(r.has_value()) << (r ? "" : r.error());
  return r ? *r : fw::LogRequest{};
}

auto Refusal(std::initializer_list<const char*> words) -> std::string {
  auto r = fw::ParseLogArgs(Args(words));
  EXPECT_FALSE(r.has_value());
  return r ? "" : r.error();
}

// 2026-12-09 14:03:22 UTC.
constexpr int64_t kT = 1796825002;

auto Entry(int64_t s, const std::string& unit, int priority,
           const std::string& message, const std::string& cursor = "c")
    -> json {
  return {{"t", s * 1000000 + 123456}, {"unit", unit},
          {"priority", priority},       {"pid", "42"},
          {"ident", unit},              {"message", message},
          {"cursor", cursor}};
}

// Times drawn as UTC, so a test does not depend on the zone it runs in.
auto Plain(std::size_t width) -> fw::LogStyle {
  fw::LogStyle s;
  s.unicode = false;
  s.width = width;
  s.calendar = [](int64_t t) {
    const auto tt = static_cast<std::time_t>(t);
    std::tm tm{};
    ::gmtime_r(&tt, &tm);
    return tm;
  };
  return s;
}

TEST(LogArgs, NoneIsEveryUnitInfoAndTheNewestFifty) {
  const auto r = Parse({});
  EXPECT_TRUE(r.units.empty());
  EXPECT_EQ(r.priority, 6);
  EXPECT_EQ(r.lines, 50);
  EXPECT_FALSE(r.lines_given);
  EXPECT_FALSE(r.follow);
  EXPECT_TRUE(r.grep.empty());
}

TEST(LogArgs, ABareNumberIsLinesAsItAlwaysWas) {
  const auto r = Parse({"100"});
  EXPECT_EQ(r.lines, 100);
  EXPECT_TRUE(r.lines_given);
  EXPECT_EQ(Parse({"fd", "20"}).lines, 20);
  EXPECT_EQ(Parse({"lines", "7"}).lines, 7);
}

TEST(LogArgs, UnitsAnywhereOnceEachInTheOrderGiven) {
  const auto r = Parse({"dnsmasq", "priority", "err", "fd", "dnsmasq"});
  EXPECT_EQ(r.units, (std::vector<std::string>{"dnsmasq", "fd"}));
  EXPECT_EQ(r.priority, 3);
}

TEST(LogArgs, PrioritiesByWordAliasOrDigit) {
  EXPECT_EQ(Parse({"priority", "warning"}).priority, 4);
  EXPECT_EQ(Parse({"priority", "warn"}).priority, 4);
  EXPECT_EQ(Parse({"priority", "ERROR"}).priority, 3);
  EXPECT_EQ(Parse({"priority", "debug"}).priority, 7);
  EXPECT_EQ(Parse({"priority", "0"}).priority, 0);
  EXPECT_NE(Refusal({"priority", "loud"}).find("not a priority"),
            std::string::npos);
  EXPECT_NE(Refusal({"priority"}).find("wants a value"),
            std::string::npos);
  EXPECT_NE(Refusal({"priority", "err", "priority", "info"})
                .find("twice"),
            std::string::npos);
}

TEST(LogArgs, GrepRunsToTheNextKeywordAndMayBeQuoted) {
  auto r = Parse({"grep", "link", "is", "down", "since", "1h"});
  EXPECT_EQ(r.grep, "link is down");
  EXPECT_EQ(r.since, "1h");
  // A unit word inside the text is text.
  EXPECT_EQ(Parse({"grep", "fd", "restarted"}).grep, "fd restarted");
  EXPECT_EQ(Parse({"grep", "\"lines", "of", "text\""}).grep,
            "lines of text");
  // Quoted, a keyword is text, and the run ends with the quote.
  r = Parse({"grep", "'a", "since", "b'", "lines", "5"});
  EXPECT_EQ(r.grep, "a since b");
  EXPECT_EQ(r.lines, 5);
  r = Parse({"grep", "\"one\"", "fd"});
  EXPECT_EQ(r.grep, "one");
  EXPECT_EQ(r.units, (std::vector<std::string>{"fd"}));
  EXPECT_NE(Refusal({"grep"}).find("text to look for"),
            std::string::npos);
}

TEST(LogArgs, ATimeRunsToTheNextKeywordOrUnit) {
  auto r = Parse({"since", "2026-12-09", "10:00", "until", "now-1h",
                  "fd"});
  EXPECT_EQ(r.since, "2026-12-09 10:00");
  EXPECT_EQ(r.until, "now-1h");
  EXPECT_EQ(r.units, (std::vector<std::string>{"fd"}));
  EXPECT_NE(Refusal({"since"}).find("wants a time"), std::string::npos);
}

TEST(LogArgs, FollowAndLinesBounds) {
  EXPECT_TRUE(Parse({"fd", "follow"}).follow);
  EXPECT_NE(Refusal({"lines", "0"}).find("1 to 5000"), std::string::npos);
  EXPECT_NE(Refusal({"5001"}).find("1 to 5000"), std::string::npos);
  EXPECT_NE(Refusal({"10", "20"}).find("twice"), std::string::npos);
}

TEST(LogArgs, AnUnknownWordNamesTheUnits) {
  const auto why = Refusal({"nginx"});
  EXPECT_NE(why.find("'nginx' is not a unit"), std::string::npos) << why;
  EXPECT_NE(why.find("f-confd"), std::string::npos) << why;
}

TEST(LogArgs, LogArgsAsksTheSameAgain) {
  for (const auto& words :
       {Args({}), Args({"fd", "sshd", "priority", "err"}),
        Args({"grep", "a", "b", "since", "1h", "lines", "50"}),
        Args({"grep", "\"since", "when\""}), Args({"grep", "x\""}),
        Args({"until", "today", "200"}), Args({"dnsmasq", "follow"})}) {
    const auto r = fw::ParseLogArgs(words);
    ASSERT_TRUE(r.has_value());
    const auto again = fw::ParseLogArgs(fw::LogArgs(*r));
    ASSERT_TRUE(again.has_value()) << again.error();
    EXPECT_EQ(again->units, r->units);
    EXPECT_EQ(again->priority, r->priority);
    EXPECT_EQ(again->grep, r->grep);
    EXPECT_EQ(again->since, r->since);
    EXPECT_EQ(again->until, r->until);
    EXPECT_EQ(again->lines, r->lines);
    EXPECT_EQ(again->follow, r->follow);
  }
}

// A stand-in for the time range grammar: `<n>h` back from now.
auto FakeParse(std::string_view text, int64_t now, int64_t)
    -> std::expected<int64_t, std::string> {
  if (text == "now") return now;
  if (text.size() >= 2 && text.back() == 'h') {
    return now - std::stoll(std::string(text.substr(0, text.size() - 1))) *
                     3600;
  }
  return std::unexpected("not a time");
}

TEST(LogPeriod, BothEndsReadByTheParser) {
  auto r = Parse({"since", "3h", "until", "1h"});
  const auto p = fw::ResolveLogPeriod(r, kT, 0, FakeParse);
  ASSERT_TRUE(p.has_value()) << p.error();
  EXPECT_EQ(p->since_s, kT - 3 * 3600);
  EXPECT_EQ(p->until_s, kT - 3600);
  EXPECT_EQ(fw::ResolveLogPeriod(Parse({}), kT, 0, FakeParse)->since_s, 0);
}

TEST(LogPeriod, RefusedWithWhy) {
  const auto bad = fw::ResolveLogPeriod(Parse({"since", "soon"}), kT, 0,
                                        FakeParse);
  ASSERT_FALSE(bad.has_value());
  EXPECT_EQ(bad.error(), "since: not a time");
  const auto backwards = fw::ResolveLogPeriod(
      Parse({"since", "1h", "until", "3h"}), kT, 0, FakeParse);
  ASSERT_FALSE(backwards.has_value());
  EXPECT_NE(backwards.error().find("not before"), std::string::npos);
  const auto follow = fw::ResolveLogPeriod(
      Parse({"until", "1h", "follow"}), kT, 0, FakeParse);
  ASSERT_FALSE(follow.has_value());
  EXPECT_NE(follow.error().find("one or the other"), std::string::npos);
}

TEST(LogFlags, TheJournalVerbsOwnFlags) {
  auto r = Parse({"fd", "dnsmasq", "priority", "warning", "grep", "lease"});
  const auto f = fw::LogJournalFlags(r, {.since_s = 100, .until_s = 200},
                                     50, "s=1;i=2");
  EXPECT_EQ(f.at("units"), "fd,dnsmasq");
  EXPECT_EQ(f.at("priority"), "4");
  EXPECT_EQ(f.at("since"), "100");
  EXPECT_EQ(f.at("until"), "200");
  EXPECT_EQ(f.at("text"), "lease");
  EXPECT_EQ(f.at("after"), "s=1;i=2");
  EXPECT_EQ(f.at("limit"), "50");
  // Every unit is no `units` flag, as the console sends it.
  const auto all = fw::LogJournalFlags(Parse({}), {}, 9999);
  EXPECT_EQ(all.count("units"), 0U);
  EXPECT_EQ(all.count("since"), 0U);
  EXPECT_EQ(all.at("limit"), "5000");
}

TEST(LogFormat, TimeInTheCalendarGiven) {
  EXPECT_EQ(fw::LogTime(kT * 1000000, Plain(80)), "Dec 09 14:03:22");
  auto plus_one = Plain(80);
  plus_one.calendar = [](int64_t t) {
    const auto tt = static_cast<std::time_t>(t + 3600);
    std::tm tm{};
    ::gmtime_r(&tt, &tm);
    return tm;
  };
  EXPECT_EQ(fw::LogTime(kT * 1000000, plus_one), "Dec 09 15:03:22");
}

TEST(LogFormat, AHeaderAndALineInColumns) {
  const auto style = Plain(100);
  EXPECT_EQ(fw::FormatLogHeader(style),
            " TIME            | UNIT       | PRIORITY | MESSAGE\n");
  EXPECT_EQ(fw::FormatLogEntry(Entry(kT, "fd", 6, "attached"), style),
            " Dec 09 14:03:22 | fd         | info     | attached\n");
}

TEST(LogFormat, ALongMessageWrapsUnderItsColumn) {
  const auto style = Plain(60);
  const auto out = fw::FormatLogEntry(
      Entry(kT, "f-confd", 4,
            "the revision was applied and the window is open for ten "
            "minutes"),
      style);
  // 43 columns before the message leave 17, held to at least 20.
  const std::string blank = " " + std::string(15, ' ') + " | " +
                            std::string(10, ' ') + " | " +
                            std::string(8, ' ') + " | ";
  EXPECT_EQ(out.find(" Dec 09 14:03:22 | f-confd    | warning  | "), 0U);
  EXPECT_NE(out.find("\n" + blank), std::string::npos) << out;
  for (std::size_t at = 0, next = 0; at < out.size(); at = next + 1) {
    next = out.find('\n', at);
    EXPECT_LE(next - at, 43U + 20U) << out;
  }
}

TEST(LogFormat, UnboundedIsOneLineAnEntry) {
  const auto out = fw::FormatLogEntry(
      Entry(kT, "fd", 6, std::string(300, 'x') + "\nsecond"), Plain(0));
  EXPECT_EQ(std::count(out.begin(), out.end(), '\n'), 1);
  EXPECT_NE(out.find("x second"), std::string::npos);
}

TEST(LogFormat, PriorityInTheThemesRoles) {
  auto style = Plain(100);
  style.theme = render::EinheitDarkTheme();
  const auto bad = render::FgAnsi(style.theme->bad);
  const auto warn = render::FgAnsi(style.theme->warn);
  const auto dim = render::FgAnsi(style.theme->dim);
  EXPECT_NE(fw::FormatLogEntry(Entry(kT, "fd", 3, "m"), style)
                .find(bad + "err"),
            std::string::npos);
  EXPECT_NE(fw::FormatLogEntry(Entry(kT, "fd", 2, "m"), style)
                .find(bad + "crit"),
            std::string::npos);
  EXPECT_NE(fw::FormatLogEntry(Entry(kT, "fd", 4, "m"), style)
                .find(warn + "warning"),
            std::string::npos);
  const auto debug = fw::FormatLogEntry(Entry(kT, "fd", 7, "noise"), style);
  EXPECT_NE(debug.find(dim + "debug"), std::string::npos);
  EXPECT_NE(debug.find(dim + "noise"), std::string::npos);
  const auto info = fw::FormatLogEntry(Entry(kT, "fd", 6, "m"), style);
  EXPECT_EQ(info.find(bad), std::string::npos);
  EXPECT_EQ(info.find(warn + "info"), std::string::npos);
  // No theme, no escape at all.
  EXPECT_EQ(fw::FormatLogEntry(Entry(kT, "fd", 3, "m"), Plain(100))
                .find('\x1b'),
            std::string::npos);
}

TEST(LogFormat, AnEscapeInAMessageIsNotObeyed) {
  const auto out = fw::FormatLogEntry(
      Entry(kT, "sshd", 6, "user \x1b]0;owned\x07 \x1b[2J\x7f \xc2\x9b"),
      Plain(200));
  EXPECT_EQ(out.find('\x1b'), std::string::npos);
  EXPECT_EQ(out.find('\x07'), std::string::npos);
  EXPECT_NE(out.find("^[]0;owned^G ^[[2J^? <U+009B>"), std::string::npos)
      << out;
  EXPECT_EQ(fw::LogPrintable("tab\there\nnext"), "tab here\nnext");
}

TEST(LogFormat, StyleFollowsTheTerminal) {
  render::TerminalCaps caps;
  caps.colors = render::ColorDepth::TrueColor;
  caps.unicode = true;
  caps.width = 132;
  auto s = fw::LogStyleFor(caps, render::EinheitDarkTheme());
  EXPECT_TRUE(s.theme.has_value());
  EXPECT_EQ(s.width, 132U);
  caps.force_plain = true;
  caps.unbounded_width = true;
  s = fw::LogStyleFor(caps, render::EinheitDarkTheme());
  EXPECT_FALSE(s.theme.has_value());
  EXPECT_EQ(s.width, 0U);
}

TEST(LogJson, TheConsolesExportLine) {
  const auto line = fw::LogJsonLine(Entry(kT, "fd", 4, "hello"));
  const auto j = json::parse(line);
  EXPECT_FALSE(j.contains("cursor"));
  EXPECT_EQ(j["time"], "2026-12-09T14:03:22.123456Z");
  EXPECT_EQ(j["priority"], "warning");
  EXPECT_EQ(j["unit"], "fd");
  EXPECT_EQ(j["message"], "hello");
  EXPECT_EQ(j["t"], kT * 1000000 + 123456);
  EXPECT_EQ(line.find('\n'), std::string::npos);
}

TEST(LogEmpty, SaysWhatDidNotMatch) {
  auto r = Parse({"fd", "priority", "err", "grep", "boom", "since", "1h"});
  EXPECT_EQ(fw::LogNothingMatched(r),
            "no log lines match (fd, err and more urgent, containing "
            "\"boom\", since 1h)");
  EXPECT_EQ(fw::LogNothingMatched(fw::LogRequest{}),
            "no log lines match (f's units, info and more urgent)");
}

/// A journal that answers from a script of answers, and records what
/// it was asked.
struct FakeJournal {
  std::deque<std::expected<json, std::string>> answers;
  std::vector<fw::JournalFlags> asked;
  auto Source() -> fw::JournalSource {
    return [this](const fw::JournalFlags& f)
               -> std::expected<json, std::string> {
      asked.push_back(f);
      if (answers.empty()) return json{{"entries", json::array()}};
      auto a = answers.front();
      answers.pop_front();
      return a;
    };
  }
};

auto Answer(std::vector<json> entries) -> json {
  json a = {{"entries", entries}, {"cursor", ""}};
  if (!entries.empty()) a["cursor"] = entries.back()["cursor"];
  return a;
}

struct Followed {
  std::string out;
  std::expected<std::size_t, std::string> result;
};

auto Follow(FakeJournal& j, const fw::LogRequest& r, int rounds)
    -> Followed {
  Followed f{.out = "", .result = 0};
  fw::FollowIo io;
  io.ask = j.Source();
  io.write = [&](const std::string& s) { f.out += s; };
  int waited = 0;
  io.wait = [&](std::chrono::milliseconds) { return ++waited > rounds; };
  io.started_s = kT;
  f.result = fw::FollowLog(
      r, {}, io,
      [](const json& e) { return e.value("message", "") + "\n"; },
      "HEADER\n");
  return f;
}

TEST(LogFollow, TheNewestThenWhatIsNewAfterTheCursor) {
  FakeJournal j;
  j.answers.push_back(Answer({Entry(kT, "fd", 6, "one", "c1"),
                              Entry(kT, "fd", 6, "two", "c2")}));
  j.answers.push_back(Answer({}));
  j.answers.push_back(Answer({Entry(kT + 1, "fd", 6, "three", "c3")}));
  j.answers.push_back(Answer({Entry(kT + 2, "fd", 6, "four", "c4")}));
  const auto f = Follow(j, Parse({"fd", "lines", "2"}), 3);
  ASSERT_TRUE(f.result.has_value());
  EXPECT_EQ(*f.result, 4U);
  EXPECT_EQ(f.out, "HEADER\none\ntwo\nthree\nfour\n");
  ASSERT_EQ(j.asked.size(), 4U);
  EXPECT_EQ(j.asked[0].at("limit"), "2");
  EXPECT_EQ(j.asked[0].count("after"), 0U);
  EXPECT_EQ(j.asked[1].at("after"), "c2");
  EXPECT_EQ(j.asked[1].at("units"), "fd");
  // An answer with nothing new keeps the place.
  EXPECT_EQ(j.asked[2].at("after"), "c2");
  EXPECT_EQ(j.asked[3].at("after"), "c3");
  EXPECT_EQ(j.asked[3].count("since"), 0U);
}

TEST(LogFollow, NothingMatchedYetFollowsFromTheNewestOfAnyUnit) {
  FakeJournal j;
  j.answers.push_back(Answer({}));
  j.answers.push_back(Answer({Entry(kT, "sshd", 6, "other", "c9")}));
  j.answers.push_back(Answer({Entry(kT + 1, "fd", 3, "boom", "c10")}));
  const auto f = Follow(j, Parse({"fd", "priority", "err"}), 1);
  ASSERT_TRUE(f.result.has_value());
  EXPECT_EQ(f.out, "HEADER\nboom\n");
  ASSERT_EQ(j.asked.size(), 3U);
  // The place: the newest line of any unit, any priority.
  EXPECT_EQ(j.asked[1].count("units"), 0U);
  EXPECT_EQ(j.asked[1].at("priority"), "7");
  EXPECT_EQ(j.asked[1].at("limit"), "1");
  EXPECT_EQ(j.asked[2].at("after"), "c9");
  EXPECT_EQ(j.asked[2].at("priority"), "3");
}

TEST(LogFollow, AnEmptyJournalFollowsFromTheStart) {
  FakeJournal j;
  const auto f = Follow(j, Parse({}), 2);
  ASSERT_TRUE(f.result.has_value());
  ASSERT_EQ(j.asked.size(), 4U);
  EXPECT_EQ(j.asked[2].at("since"), std::to_string(kT));
  EXPECT_EQ(j.asked[2].count("after"), 0U);
}

TEST(LogFollow, AFirstFailureEndsItALaterOneIsSaidOnce) {
  FakeJournal j;
  j.answers.push_back(std::unexpected(std::string("f-confd is down")));
  auto f = Follow(j, Parse({}), 3);
  ASSERT_FALSE(f.result.has_value());
  EXPECT_EQ(f.result.error(), "f-confd is down");
  EXPECT_TRUE(f.out.empty());

  FakeJournal k;
  k.answers.push_back(Answer({Entry(kT, "fd", 6, "one", "c1")}));
  k.answers.push_back(std::unexpected(std::string("busy")));
  k.answers.push_back(std::unexpected(std::string("busy")));
  k.answers.push_back(Answer({Entry(kT, "fd", 6, "two", "c2")}));
  f = Follow(k, Parse({"fd"}), 3);
  ASSERT_TRUE(f.result.has_value());
  EXPECT_EQ(f.out,
            "HEADER\none\n  (the journal did not answer: busy; asking "
            "again)\ntwo\n");
  EXPECT_EQ(k.asked[3].at("after"), "c1");
}

// The box an hour east of UTC: kT is 15:03:22 there, its midnight 54202
// seconds before.
constexpr int64_t kCet = 3600;
constexpr int64_t kMidnight = kT - 54202;

auto Point(std::string_view text) -> std::expected<int64_t, std::string> {
  return fw::LogTimePoint(text, kT, kCet);
}

TEST(LogTimes, TheConsolesGrammar) {
  EXPECT_EQ(Point("now"), kT);
  EXPECT_EQ(Point("2h"), kT - 7200);
  EXPECT_EQ(Point("now-1h"), kT - 3600);
  EXPECT_EQ(Point("last 3 hours"), kT - 3 * 3600);
  EXPECT_EQ(Point("1h30m"), kT - 5400);
  EXPECT_EQ(Point("@1796800000"), 1796800000);
  EXPECT_EQ(Point("2026-12-09T10:00:00Z"), 1796810400);
  // Without a zone, the box's.
  EXPECT_EQ(Point("2026-12-09T10:00"), 1796810400 - kCet);
  EXPECT_EQ(Point("2026-12-09 10:00"), 1796810400 - kCet);
}

TEST(LogTimes, TheBoxsCalendarWords) {
  EXPECT_EQ(Point("today"), kMidnight);
  EXPECT_EQ(Point("Yesterday"), kMidnight - 86400);
  EXPECT_EQ(Point("10:00"), kMidnight + 36000);
  EXPECT_EQ(Point("09:30:15"), kMidnight + 9 * 3600 + 1815);
}

TEST(LogTimes, BadInputIsTheParsersReasonOnce) {
  auto bad = Point("soon");
  ASSERT_FALSE(bad.has_value());
  EXPECT_NE(bad.error().find("'soon' is not a time"), std::string::npos)
      << bad.error();
  // The shared parser's sentence, as the console says it, and nothing
  // added after it.
  EXPECT_EQ(bad.error(),
            fw::ParseTimePoint("soon", kT, {.zone_offset_s = kCet}).error());
  bad = Point("25:00");
  ASSERT_FALSE(bad.has_value());
  EXPECT_NE(bad.error().find("not a time of day"), std::string::npos);
  bad = Point("2026-13-40T10:00");
  ASSERT_FALSE(bad.has_value());
  EXPECT_FALSE(bad.error().empty());
}

TEST(LogTimes, ThePeriodWithTheRealGrammar) {
  auto p = fw::ResolveLogPeriod(Parse({"since", "today", "until", "10:00"}),
                                kT, kCet, fw::LogTimePoint);
  ASSERT_TRUE(p.has_value()) << p.error();
  EXPECT_EQ(p->since_s, kMidnight);
  EXPECT_EQ(p->until_s, kMidnight + 36000);
  const auto later = fw::ResolveLogPeriod(Parse({"since", "23:00"}), kT,
                                          kCet, fw::LogTimePoint);
  ASSERT_FALSE(later.has_value());
  EXPECT_EQ(later.error(), "since (23:00) is still to come");
  const auto bad = fw::ResolveLogPeriod(Parse({"until", "tomorrowish"}), kT,
                                        kCet, fw::LogTimePoint);
  ASSERT_FALSE(bad.has_value());
  EXPECT_EQ(bad.error().find("until: 'tomorrowish' is not a time"), 0U)
      << bad.error();
}

auto Words(std::initializer_list<const char*> args) -> std::string {
  const auto r = Parse(args);
  const auto p = fw::ResolveLogPeriod(r, kT, kCet, fw::LogTimePoint);
  EXPECT_TRUE(p.has_value());
  return fw::LogPeriodWords(r, p.value_or(fw::LogPeriod{}), kT, kCet);
}

TEST(LogTimes, ThePeriodInTheConsolesWords) {
  EXPECT_EQ(Words({}), "");
  EXPECT_EQ(Words({"since", "2h"}), "Last 2 hours");
  EXPECT_EQ(Words({"since", "now-15m"}), "Last 15 minutes");
  EXPECT_EQ(Words({"since", "today"}), "Today");
  EXPECT_EQ(Words({"since", "yesterday", "until", "today"}), "Yesterday");
  EXPECT_EQ(Words({"since", "today", "until", "10:00"}),
            "9 Dec 00:00 to 10:00");
  EXPECT_EQ(Words({"since", "2026-12-09T10:00"}), "9 Dec 10:00 to now");
  EXPECT_EQ(Words({"until", "10:00"}), "until 9 Dec 10:00");
}

TEST(LogTimes, TheCaptionSaysTheFilterAndThePeriod) {
  const auto r = Parse({"fd", "sshd", "priority", "warning", "since", "2h"});
  const auto p = fw::ResolveLogPeriod(r, kT, kCet, fw::LogTimePoint);
  ASSERT_TRUE(p.has_value());
  EXPECT_EQ(fw::LogCaption(r, *p, kT, kCet),
            "fd, sshd, warning and more urgent; Last 2 hours");
  EXPECT_EQ(fw::LogCaption(Parse({}), {}, kT, kCet),
            "f's units, info and more urgent; any time");
}

TEST(LogTimes, TheHeaderSaysTheZone) {
  auto style = Plain(100);
  style.zone = "CET";
  EXPECT_EQ(fw::FormatLogHeader(style),
            " TIME (CET)      | UNIT       | PRIORITY | MESSAGE\n");
}

}  // namespace
