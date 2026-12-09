// The one grammar of a period of time (adapters/fw/time_range.h): the
// console's time range picker and the CLI's `show log since ... until`.

#include "adapters/fw/time_range.h"

#include <gtest/gtest.h>

namespace einheit::adapters::fw {
namespace {

// 2026-12-09T13:30:00Z, a Wednesday.
constexpr int64_t kNow = 1796823000;
constexpr int64_t kHour = 3600;
constexpr int64_t kDay = 86400;

TEST(TimeRangeTest, NowIsTheClock) {
  EXPECT_EQ(IsoUtc(kNow), "2026-12-09T13:30:00Z");
  EXPECT_EQ(ParseTimePoint("now", kNow).value(), kNow);
  EXPECT_EQ(ParseTimePoint(" NOW ", kNow).value(), kNow);
}

TEST(TimeRangeTest, DurationsInEveryUsualSpelling) {
  EXPECT_EQ(ParseDuration("15m").value(), 900);
  EXPECT_EQ(ParseDuration("15 min").value(), 900);
  EXPECT_EQ(ParseDuration("3h").value(), 3 * kHour);
  EXPECT_EQ(ParseDuration("3 hours").value(), 3 * kHour);
  EXPECT_EQ(ParseDuration("1 hour").value(), kHour);
  EXPECT_EQ(ParseDuration("2d").value(), 2 * kDay);
  EXPECT_EQ(ParseDuration("2 Days").value(), 2 * kDay);
  EXPECT_EQ(ParseDuration("1w").value(), 7 * kDay);
  EXPECT_EQ(ParseDuration("1 week").value(), 7 * kDay);
  EXPECT_EQ(ParseDuration("1mo").value(), 30 * kDay);
  EXPECT_EQ(ParseDuration("1y").value(), 365 * kDay);
  EXPECT_EQ(ParseDuration("90s").value(), 90);
  EXPECT_EQ(ParseDuration("1h30m").value(), 5400);
  EXPECT_EQ(ParseDuration("1h 30m").value(), 5400);
}

TEST(TimeRangeTest, WhatIsNotADuration) {
  for (const char* bad : {"", "h", "3", "3x", "3 fortnights", "-3h",
                          "3.5h", "1h-", "11y", "9999999999h", "0h"}) {
    EXPECT_FALSE(ParseDuration(bad).has_value()) << bad;
  }
  EXPECT_NE(ParseDuration("3x").error().find("15m"), std::string::npos);
  EXPECT_NE(ParseDuration("11y").error().find("ten years"),
            std::string::npos);
}

TEST(TimeRangeTest, DurationTokensAreTheShortestWords) {
  EXPECT_EQ(DurationToken(900), "15m");
  EXPECT_EQ(DurationToken(kHour), "1h");
  EXPECT_EQ(DurationToken(5400), "1h30m");
  // A day is 24h, as the old word had it; two are 2d.
  EXPECT_EQ(DurationToken(kDay), "24h");
  EXPECT_EQ(DurationToken(2 * kDay), "2d");
  EXPECT_EQ(DurationToken(7 * kDay), "7d");
  EXPECT_EQ(DurationToken(365 * kDay), "1y");
  EXPECT_EQ(DurationToken(61), "1m1s");
}

TEST(TimeRangeTest, RelativePoints) {
  EXPECT_EQ(ParseTimePoint("now-1h", kNow).value(), kNow - kHour);
  EXPECT_EQ(ParseTimePoint("now - 1h", kNow).value(), kNow - kHour);
  EXPECT_EQ(ParseTimePoint("1h", kNow).value(), kNow - kHour);
  EXPECT_EQ(ParseTimePoint("last 3h", kNow).value(), kNow - 3 * kHour);
  EXPECT_EQ(ParseTimePoint("Last 2 days", kNow).value(), kNow - 2 * kDay);
  EXPECT_EQ(ParseTimePoint("-15m", kNow).value(), kNow - 900);
  EXPECT_FALSE(ParseTimePoint("now+1h", kNow).has_value());
  EXPECT_FALSE(ParseTimePoint("tomorrow", kNow).has_value());
  EXPECT_FALSE(ParseTimePoint("", kNow).has_value());
}

TEST(TimeRangeTest, IsoTimes) {
  EXPECT_EQ(ParseTimePoint("2026-12-09T13:30:00Z", kNow).value(), kNow);
  EXPECT_EQ(ParseTimePoint("2026-12-09t13:30z", kNow).value(), kNow);
  EXPECT_EQ(ParseTimePoint("2026-12-09 14:30:00+01:00", kNow).value(),
            kNow);
  EXPECT_EQ(ParseTimePoint("2026-12-09T14:30+0100", kNow).value(), kNow);
  EXPECT_EQ(ParseTimePoint("2026-12-09T08:30:00-05:00", kNow).value(),
            kNow);
  EXPECT_EQ(ParseTimePoint("2026-12-09T13:30:00.123456Z", kNow).value(),
            kNow);
  EXPECT_EQ(ParseTimePoint("2026-12-09Z", kNow).value(),
            kNow - 13 * kHour - 1800);
  EXPECT_EQ(ParseTimePoint("1970-01-01T00:00:00Z", kNow).value(), 0);
  EXPECT_EQ(ParseTimePoint("2024-02-29T00:00:00Z", kNow).value(),
            1709164800);
  EXPECT_EQ(ParseTimePoint("@1796823000", kNow).value(), kNow);
}

TEST(TimeRangeTest, AnIsoTimeWithoutAZoneOnlyWhereOneIsMeant) {
  const auto no = ParseTimePoint("2026-12-09T14:30", kNow);
  ASSERT_FALSE(no.has_value());
  EXPECT_NE(no.error().find("time zone"), std::string::npos);
  TimeRangeOptions berlin{.zone_offset_s = kHour};
  EXPECT_EQ(ParseTimePoint("2026-12-09T14:30", kNow, berlin).value(), kNow);
  EXPECT_EQ(ParseTimePoint("2026-12-09", kNow, berlin).value(),
            kNow - 14 * kHour - 1800);
}

TEST(TimeRangeTest, WhatIsNotATime) {
  for (const char* bad :
       {"2026-13-01T00:00Z", "2026-02-30T00:00Z", "2025-02-29T00:00Z",
        "2026-12-09T24:00Z", "2026-12-09T12:60Z", "1969-12-31T23:59Z",
        "2026-12-9T10:00Z", "2026-12-09T10Z", "2026-12-09T10:00:00+25:00",
        "2026-12-09T10:00:00Zjunk", "@", "@12x", "<script>"}) {
    EXPECT_FALSE(ParseTimePoint(bad, kNow).has_value()) << bad;
  }
  EXPECT_FALSE(ParseTimePoint(std::string(100, '1'), kNow).has_value());
}

TEST(TimeRangeTest, ARelativeRange) {
  const auto r = ParseTimeRange("now-1h", "now", kNow);
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(r->since, kNow - kHour);
  EXPECT_EQ(r->until, kNow);
  EXPECT_TRUE(r->live);
  EXPECT_EQ(r->from, "now-1h");
  EXPECT_EQ(r->to, "now");
  // No end is now; the words are written the canonical way.
  const auto s = ParseTimeRange("last 3 hours", "", kNow);
  ASSERT_TRUE(s.has_value());
  EXPECT_EQ(s->from, "now-3h");
  EXPECT_EQ(s->to, "now");
  EXPECT_TRUE(s->live);
}

TEST(TimeRangeTest, AnAbsoluteRange) {
  const auto r = ParseTimeRange("2026-12-09T10:00:00+01:00",
                                "2026-12-09T13:30:00Z", kNow - 60);
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(r->since, kNow - 4 * kHour - 1800);
  EXPECT_EQ(r->until, kNow - 60);
  EXPECT_EQ(r->from, "2026-12-09T09:00:00Z");
  // The end was after that request's now: pulled back, and live.
  EXPECT_EQ(r->to, "now");
  EXPECT_TRUE(r->live);
  const auto past = ParseTimeRange("@1796806800", "@1796810400", kNow);
  ASSERT_TRUE(past.has_value());
  EXPECT_FALSE(past->live);
  EXPECT_EQ(past->from, "2026-12-09T09:00:00Z");
  EXPECT_EQ(past->to, "2026-12-09T10:00:00Z");
  // Two relative ends: a window that does not move with the clock's end.
  const auto rel = ParseTimeRange("now-2h", "now-1h", kNow);
  ASSERT_TRUE(rel.has_value());
  EXPECT_FALSE(rel->live);
  EXPECT_EQ(rel->until, kNow - kHour);
  EXPECT_EQ(rel->to, "now-1h");
}

TEST(TimeRangeTest, TheFutureIsPulledBackToNow) {
  const auto r = ParseTimeRange("now-1h", "2027-01-01T00:00:00Z", kNow);
  ASSERT_TRUE(r.has_value());
  EXPECT_EQ(r->until, kNow);
  EXPECT_EQ(r->to, "now");
  EXPECT_TRUE(r->live);
  // A start that is not in the past is refused.
  EXPECT_FALSE(ParseTimeRange("2027-01-01T00:00:00Z", "", kNow).has_value());
  EXPECT_FALSE(ParseTimeRange("now", "now", kNow).has_value());
}

TEST(TimeRangeTest, AStartNotBeforeTheEndIsRefused) {
  const auto r = ParseTimeRange("2026-12-09T12:00:00Z",
                                "2026-12-09T11:00:00Z", kNow);
  ASSERT_FALSE(r.has_value());
  EXPECT_EQ(r.error(), "the start is not before the end");
  EXPECT_FALSE(ParseTimeRange("2026-12-09T12:00:00Z",
                              "2026-12-09T12:00:00Z", kNow)
                   .has_value());
  EXPECT_FALSE(ParseTimeRange("now-1h", "now-2h", kNow).has_value());
  EXPECT_FALSE(ParseTimeRange("", "now", kNow).has_value());
  const auto bad = ParseTimeRange("now-1h", "tomorrow", kNow);
  ASSERT_FALSE(bad.has_value());
  EXPECT_TRUE(bad.error().starts_with("end: ")) << bad.error();
}

TEST(TimeRangeTest, TooLongARangeStartsLater) {
  TimeRangeOptions year{.longest_s = 365 * kDay};
  const auto r = ParseTimeRange("now-5y", "now", kNow, year);
  ASSERT_TRUE(r.has_value());
  EXPECT_EQ(r->since, kNow - 365 * kDay);
  EXPECT_EQ(r->from, "now-1y");
  const auto a =
      ParseTimeRange("2020-01-01T00:00:00Z", "2026-01-01T00:00:00Z", kNow,
                     year);
  ASSERT_TRUE(a.has_value());
  EXPECT_EQ(a->until - a->since, 365 * kDay);
  EXPECT_EQ(a->from, IsoUtc(a->since));
  EXPECT_EQ(a->to, "2026-01-01T00:00:00Z");
}

TEST(TimeRangeTest, AnAddressOldAndNew) {
  // from and to.
  auto [r, err] = TimeRangeOfQuery("now-6h", "", "", kNow, kHour);
  EXPECT_EQ(err, "");
  EXPECT_EQ(r.since, kNow - 6 * kHour);
  // The old words still work, and become from/to.
  for (const char* w : {"15m", "1h", "6h", "24h", "7d", "30d", "1y"}) {
    auto [o, e] = TimeRangeOfQuery("", "", w, kNow, 900);
    EXPECT_EQ(e, "") << w;
    EXPECT_EQ(o.from, std::string("now-") + w);
    EXPECT_EQ(RangeWord(o), w);
  }
  // from wins over range.
  auto [both, e2] = TimeRangeOfQuery("now-2h", "", "7d", kNow, kHour);
  EXPECT_EQ(both.from, "now-2h");
  // Nothing: the default, and no complaint.
  auto [none, e3] = TimeRangeOfQuery("", "", "", kNow, 900);
  EXPECT_EQ(none.from, "now-15m");
  EXPECT_EQ(e3, "");
  // Unreadable: the default, and why.
  auto [bad, e4] = TimeRangeOfQuery("soon", "", "", kNow, 900);
  EXPECT_EQ(bad.from, "now-15m");
  EXPECT_NE(e4, "");
  auto [old, e5] = TimeRangeOfQuery("", "", "5y", kNow, 900);
  EXPECT_EQ(old.from, "now-15m");
  EXPECT_NE(e5.find("not a time range"), std::string::npos);
  auto [half, e6] = TimeRangeOfQuery("", "now-1h", "", kNow, 900);
  EXPECT_NE(e6.find("no start"), std::string::npos);
  EXPECT_EQ(RangeWord(LastRange(5400, kNow)), "");
}

TEST(TimeRangeTest, InWords) {
  EXPECT_EQ(TimeRangeWords(LastRange(kHour, kNow), kNow), "Last 1 hour");
  EXPECT_EQ(TimeRangeWords(LastRange(900, kNow), kNow), "Last 15 minutes");
  EXPECT_EQ(TimeRangeWords(LastRange(kDay, kNow), kNow), "Last 24 hours");
  EXPECT_EQ(TimeRangeWords(LastRange(7 * kDay, kNow), kNow), "Last 7 days");
  EXPECT_EQ(TimeRangeWords(LastRange(5400, kNow), kNow),
            "Last 1 hour 30 minutes");
  EXPECT_EQ(TimeRangeWords(LastRange(365 * kDay, kNow), kNow),
            "Last 1 year");
  // In the zone asked for: 10:00 to 14:30 at +01:00.
  const auto r = ParseTimeRange("2026-12-09T09:00:00Z",
                                "2026-12-09T13:30:00Z", kNow + 60);
  ASSERT_TRUE(r.has_value());
  EXPECT_EQ(TimeRangeWords(*r, kNow + 60, kHour), "9 Dec 10:00 to 14:30");
  EXPECT_EQ(TimeRangeWords(*r, kNow + 60), "9 Dec 09:00 to 13:30");
  const auto two = ParseTimeRange("2026-12-08T22:00:00Z",
                                  "2026-12-09T07:00:05Z", kNow);
  EXPECT_EQ(TimeRangeWords(*two, kNow, kHour),
            "8 Dec 23:00 to 9 Dec 08:00:05");
  const auto last_year = ParseTimeRange("2025-06-01T00:00:00Z",
                                        "2025-06-02T00:00:00Z", kNow);
  EXPECT_EQ(TimeRangeWords(*last_year, kNow),
            "1 Jun 2025 00:00 to 2 Jun 2025 00:00");
  const auto open = ParseTimeRange("2026-12-09T09:00:00Z", "now", kNow);
  EXPECT_EQ(TimeRangeWords(*open, kNow, kHour), "9 Dec 10:00 to now");
}

TEST(TimeRangeTest, TodayYesterdayAndThisWeekInTheirZone) {
  // Midnight of 9 Dec at +01:00 is 8 Dec 23:00 UTC.
  const auto today = ParseTimeRange("2026-12-08T23:00:00Z", "now", kNow);
  EXPECT_EQ(TimeRangeWords(*today, kNow, kHour), "Today");
  EXPECT_EQ(TimeRangeWords(*today, kNow, 0), "8 Dec 23:00 to now");
  const auto yesterday = ParseTimeRange("2026-12-07T23:00:00Z",
                                        "2026-12-08T23:00:00Z", kNow);
  EXPECT_EQ(TimeRangeWords(*yesterday, kNow, kHour), "Yesterday");
  // 9 Dec 2026 is a Wednesday: the week began on Monday the 7th.
  const auto week = ParseTimeRange("2026-12-06T23:00:00Z", "now", kNow);
  EXPECT_EQ(TimeRangeWords(*week, kNow, kHour), "This week");
}

TEST(TimeRangeTest, TheBoxZoneIsTheCLibrarys) {
  // The test's own process: whatever zone it runs in, it has a name and
  // an offset of at most a day.
  const auto z = BoxZone(kNow);
  EXPECT_FALSE(z.name.empty());
  EXPECT_LT(z.offset_s < 0 ? -z.offset_s : z.offset_s, kDay);
}

TEST(TimeRangeTest, TodayYesterdayAndATimeOfDay) {
  // kNow is 13:30:00Z on 9 Dec. In UTC, when no zone is named:
  const int64_t midnight = kNow - 13 * kHour - 1800;
  EXPECT_EQ(ParseTimePoint("today", kNow).value(), midnight);
  EXPECT_EQ(ParseTimePoint("Yesterday", kNow).value(), midnight - kDay);
  EXPECT_EQ(ParseTimePoint("09:15", kNow).value(), midnight + 9 * kHour + 900);
  EXPECT_EQ(ParseTimePoint("09:15:30", kNow).value(),
            midnight + 9 * kHour + 930);
  EXPECT_EQ(ParseTimePoint("00:00", kNow).value(), midnight);
  // East of UTC: at +05:30 it is 19:00 on 9 Dec, and its midnight is
  // 18:30Z on the 8th.
  TimeRangeOptions east{.zone_offset_s = 5 * kHour + 1800};
  const int64_t east_midnight = midnight - 5 * kHour - 1800;
  EXPECT_EQ(ParseTimePoint("today", kNow, east).value(), east_midnight);
  EXPECT_EQ(ParseTimePoint("yesterday", kNow, east).value(),
            east_midnight - kDay);
  EXPECT_EQ(ParseTimePoint("18:00", kNow, east).value(),
            east_midnight + 18 * kHour);
  // Past local midnight while UTC is not: at +12:00 it is already the
  // 10th, whose midnight is 12:00Z on the 9th.
  TimeRangeOptions far{.zone_offset_s = 12 * kHour};
  EXPECT_EQ(ParseTimePoint("today", kNow, far).value(), midnight + 12 * kHour);
  // West of UTC: at -05:00 it is 08:30 on the 9th.
  TimeRangeOptions west{.zone_offset_s = -5 * kHour};
  EXPECT_EQ(ParseTimePoint("today", kNow, west).value(), midnight + 5 * kHour);
  for (const char* bad : {"24:00", "12:60", "12:00:60", "9:15", "12:5",
                          "12-15", "1215", "12:15:5", "today2"}) {
    EXPECT_FALSE(ParseTimePoint(bad, kNow).has_value()) << bad;
  }
}

TEST(TimeRangeTest, TodayAndATimeOfDayAsAStart) {
  // today to now: absolute ends, written as ISO, and live.
  const auto t = ParseTimeRange("today", "", kNow);
  ASSERT_TRUE(t.has_value()) << t.error();
  EXPECT_EQ(t->from, "2026-12-09T00:00:00Z");
  EXPECT_TRUE(t->live);
  EXPECT_EQ(TimeRangeWords(*t, kNow), "Today");
  const auto y = ParseTimeRange("yesterday", "today", kNow);
  ASSERT_TRUE(y.has_value());
  EXPECT_EQ(y->to, "2026-12-09T00:00:00Z");
  EXPECT_EQ(TimeRangeWords(*y, kNow), "Yesterday");
  const auto morning = ParseTimeRange("09:00", "12:00", kNow);
  ASSERT_TRUE(morning.has_value());
  EXPECT_EQ(morning->until - morning->since, 3 * kHour);
  EXPECT_FALSE(morning->live);
  // A time of day later than now is a start in the future: refused.
  const auto later = ParseTimeRange("14:00", "", kNow);
  ASSERT_FALSE(later.has_value());
  EXPECT_EQ(later.error(), "the start is not in the past");
  // As an end, it is pulled back to now.
  const auto to_later = ParseTimeRange("13:00", "23:00", kNow);
  ASSERT_TRUE(to_later.has_value());
  EXPECT_EQ(to_later->until, kNow);
  EXPECT_TRUE(to_later->live);
  // In a zone east of UTC, 18:00 there is 12:30Z.
  TimeRangeOptions east{.zone_offset_s = 5 * kHour + 1800};
  const auto e = ParseTimeRange("18:00", "", kNow, east);
  ASSERT_TRUE(e.has_value());
  EXPECT_EQ(e->from, "2026-12-09T12:30:00Z");
}

}  // namespace
}  // namespace einheit::adapters::fw
