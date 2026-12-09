/// @file test_ui_history.cc
/// @brief The dashboard's history: rates from counters, the rings and
/// their coarser tiers, and the drop counts.
///
/// What these pin is what a plot would otherwise get quietly wrong: a
/// counter that starts again must not become a spike, a second nothing
/// was sampled in must not read as zero or as the value before it, and
/// a ring that wrapped must not hand back what it held a lap ago.

#include <cmath>
#include <limits>
#include <string>
#include <tuple>
#include <vector>

#include <gtest/gtest.h>

#include "adapters/fw/history.h"

namespace einheit::adapters::fw {
namespace {

TEST(RateTracker, TheFirstReadingHasNoRate) {
  RateTracker r;
  EXPECT_TRUE(std::isnan(r.Update(1000, 10.0)));
}

TEST(RateTracker, ARateIsTheDeltaOverTheTimeBetween) {
  RateTracker r;
  r.Update(1000, 10.0);
  EXPECT_DOUBLE_EQ(r.Update(1500, 11.0), 500.0);
  EXPECT_DOUBLE_EQ(r.Update(1500, 13.0), 0.0);
  EXPECT_DOUBLE_EQ(r.Update(1600, 13.5), 200.0);
}

TEST(RateTracker, ACounterThatStartsAgainIsAGapNotASpike) {
  RateTracker r;
  r.Update(1'000'000, 10.0);
  r.Update(1'000'500, 11.0);
  // A reload restarted the policy's counters.
  EXPECT_TRUE(std::isnan(r.Update(40, 12.0)));
  // And the reading after that is a rate again, from the new baseline.
  EXPECT_DOUBLE_EQ(r.Update(140, 13.0), 100.0);
}

TEST(RateTracker, TimeThatDidNotMoveGivesNoRate) {
  RateTracker r;
  r.Update(10, 5.0);
  EXPECT_TRUE(std::isnan(r.Update(20, 5.0)));
  EXPECT_TRUE(std::isnan(r.Update(30, 4.0)));
}

TEST(RateTracker, ResetForgetsTheBaseline) {
  RateTracker r;
  r.Update(10, 1.0);
  r.Reset();
  EXPECT_TRUE(std::isnan(r.Update(20, 2.0)));
  EXPECT_DOUBLE_EQ(r.Update(30, 3.0), 10.0);
}

TEST(Series, ASampleIsReadBackInItsBucket) {
  Series s({{1, 10}});
  s.Push(100, 5.0);
  s.Push(101, 7.0);
  const auto w = s.Read(0, 101, 3);
  ASSERT_EQ(w.values.size(), 3U);
  EXPECT_EQ(w.start_s, 99);
  EXPECT_EQ(w.step_s, 1);
  EXPECT_TRUE(std::isnan(w.values[0]));
  EXPECT_DOUBLE_EQ(w.values[1], 5.0);
  // The newest bucket is still open and already readable.
  EXPECT_DOUBLE_EQ(w.values[2], 7.0);
}

TEST(Series, ACoarserTierHoldsTheMeanOfItsSamples) {
  Series s({{1, 100}, {10, 10}});
  for (int t = 100; t < 110; ++t) s.Push(t, t - 100);  // 0..9, mean 4.5
  for (int t = 110; t < 120; ++t) s.Push(t, 20.0);
  const auto w = s.Read(1, 119, 20);
  ASSERT_EQ(w.values.size(), 2U);
  EXPECT_EQ(w.start_s, 100);
  EXPECT_EQ(w.step_s, 10);
  EXPECT_DOUBLE_EQ(w.values[0], 4.5);
  EXPECT_DOUBLE_EQ(w.values[1], 20.0);
}

TEST(Series, SecondsNothingWasSampledInAreGaps) {
  Series s({{1, 100}});
  s.Push(100, 1.0);
  s.Push(105, 2.0);
  const auto w = s.Read(0, 105, 6);
  ASSERT_EQ(w.values.size(), 6U);
  EXPECT_DOUBLE_EQ(w.values[0], 1.0);
  for (int i = 1; i <= 4; ++i) EXPECT_TRUE(std::isnan(w.values[i])) << i;
  EXPECT_DOUBLE_EQ(w.values[5], 2.0);
}

TEST(Series, ANanSampleOpensItsBucketWithoutAValue) {
  Series s({{1, 100}, {10, 10}});
  s.Push(100, 4.0);
  s.Push(101, std::nan(""));
  s.Push(102, 6.0);
  const auto fine = s.Read(0, 102, 3);
  EXPECT_DOUBLE_EQ(fine.values[0], 4.0);
  EXPECT_TRUE(std::isnan(fine.values[1]));
  EXPECT_DOUBLE_EQ(fine.values[2], 6.0);
  // The mean of a coarse bucket is over the samples that had a value.
  EXPECT_DOUBLE_EQ(s.Read(1, 102, 10).values[0], 5.0);
}

TEST(Series, TheRingWrapsAndForgetsWhatFellOut) {
  Series s({{1, 5}});
  for (int t = 0; t < 12; ++t) s.Push(t, t);
  // Asking for more than the ring holds gives what it holds.
  const auto w = s.Read(0, 11, 60);
  ASSERT_EQ(w.values.size(), 5U);
  EXPECT_EQ(w.start_s, 7);
  for (int i = 0; i < 5; ++i) EXPECT_DOUBLE_EQ(w.values[i], 7 + i);
}

TEST(Series, AfterALongSilenceNoSlotHoldsALapOldValue) {
  Series s({{1, 5}});
  for (int t = 0; t < 5; ++t) s.Push(t, 100 + t);
  // Twenty seconds of nothing, then one sample: every slot of the ring
  // still physically holds 100..104.
  s.Push(25, 9.0);
  const auto w = s.Read(0, 25, 5);
  ASSERT_EQ(w.values.size(), 5U);
  for (int i = 0; i < 4; ++i) EXPECT_TRUE(std::isnan(w.values[i])) << i;
  EXPECT_DOUBLE_EQ(w.values[4], 9.0);
  s.Push(26, 10.0);
  const auto next = s.Read(0, 26, 5);
  for (int i = 0; i < 3; ++i) EXPECT_TRUE(std::isnan(next.values[i])) << i;
  EXPECT_DOUBLE_EQ(next.values[3], 9.0);
  EXPECT_DOUBLE_EQ(next.values[4], 10.0);
}

TEST(Series, ReadingPastTheNewestSampleIsAGap) {
  Series s({{1, 10}});
  s.Push(100, 3.0);
  const auto w = s.Read(0, 103, 4);
  EXPECT_DOUBLE_EQ(w.values[0], 3.0);
  for (int i = 1; i < 4; ++i) EXPECT_TRUE(std::isnan(w.values[i])) << i;
}

TEST(Series, NothingBeforeTheFirstSampleIsInvented) {
  Series s({{1, 10}});
  s.Push(100, 3.0);
  const auto w = s.Read(0, 100, 10);
  ASSERT_EQ(w.values.size(), 10U);
  for (int i = 0; i < 9; ++i) EXPECT_TRUE(std::isnan(w.values[i])) << i;
}

TEST(Series, AClockThatSteppedBackIsIgnored) {
  Series s({{1, 10}});
  s.Push(100, 1.0);
  s.Push(101, 2.0);
  s.Push(90, 50.0);
  const auto w = s.Read(0, 101, 2);
  EXPECT_DOUBLE_EQ(w.values[0], 1.0);
  EXPECT_DOUBLE_EQ(w.values[1], 2.0);
}

TEST(Series, SeveralSamplesInOneFineBucketAreAveraged) {
  Series s({{1, 10}});
  s.Push(100, 2.0);
  s.Push(100, 4.0);
  s.Push(101, 0.0);
  EXPECT_DOUBLE_EQ(s.Read(0, 101, 2).values[0], 3.0);
}

TEST(Series, AnUnknownTierReadsEmpty) {
  Series s({{1, 10}});
  EXPECT_TRUE(s.Read(3, 100, 10).values.empty());
  // A tier that could hold nothing is not a tier.
  Series none({{0, 10}, {1, 0}});
  EXPECT_EQ(none.Tiers(), 0U);
}

TEST(Tiers, AYearAtFallingResolution) {
  const auto t = DefaultTiers(1);
  ASSERT_EQ(t.size(), 3U);
  EXPECT_EQ(t[0].step_s * static_cast<int>(t[0].capacity), 86400);
  EXPECT_EQ(t[1].step_s * static_cast<int64_t>(t[1].capacity),
            30 * 86400);
  EXPECT_EQ(t[2].step_s * static_cast<int64_t>(t[2].capacity),
            365 * 86400);
  EXPECT_EQ(t[1].step_s, 60);
  EXPECT_EQ(t[2].step_s, 3600);
  // A slower sampler keeps the same day in fewer points.
  const auto slow = DefaultTiers(5);
  EXPECT_EQ(slow[0].step_s, 5);
  EXPECT_EQ(slow[0].capacity, 17280U);
  EXPECT_EQ(DefaultTiers(0)[0].step_s, 1);
  // What is kept in memory only, past the budget: a day.
  const auto s = ShortTiers(1);
  EXPECT_EQ(s[2].step_s * static_cast<int>(s[2].capacity), 86400);
}

TEST(Range, EachWordSelectsATierThatHoldsIt) {
  const auto tiers = DefaultTiers(1);
  for (const char* word : {"15m", "1h", "6h", "24h", "7d", "30d", "1y"}) {
    const auto r = ParseRange(word);
    EXPECT_EQ(r.word, word);
    ASSERT_LT(r.tier, tiers.size());
    EXPECT_LE(r.span_s, tiers[r.tier].step_s *
                            static_cast<int64_t>(tiers[r.tier].capacity))
        << word;
    // Never more points than a day of seconds' worth of six hours.
    EXPECT_LE(r.span_s / tiers[r.tier].step_s, 6 * 3600) << word;
  }
  EXPECT_EQ(ParseRange("1h").tier, 0U);
  EXPECT_EQ(ParseRange("24h").tier, 1U);
  EXPECT_EQ(ParseRange("7d").tier, 1U);
  EXPECT_EQ(ParseRange("30d").tier, 2U);
  EXPECT_EQ(ParseRange("1y").tier, 2U);
  EXPECT_EQ(ParseRange("").word, "1h");
  EXPECT_EQ(ParseRange("7 years").word, "1h");
  EXPECT_EQ(ParseRange("", "15m").word, "15m");
  EXPECT_EQ(ParseRange("x", "also wrong").word, "1h");
}

TEST(Range, AMemoryOnlySeriesReadsTheFinestTierThatHoldsTheSpan) {
  const auto s = ShortTiers(1);
  EXPECT_EQ(TierFor(s, 3600), 1U);
  EXPECT_EQ(TierFor(s, 900), 0U);
  // Past what it holds: the coarsest.
  EXPECT_EQ(TierFor(s, 30 * 86400), 2U);
}

TEST(Downsample, MeansOfNeighboursAndGapsStayGaps) {
  Window w;
  w.start_s = 100;
  w.step_s = 1;
  const double nan = std::numeric_limits<double>::quiet_NaN();
  w.values = {1, 3, nan, nan, 5, nan, 7};
  const auto d = Downsample(w, 4);
  // Groups of three, the first aligned to 99: [-, 1, 3] [-, -, 5] [-, 7].
  ASSERT_EQ(d.values.size(), 3U);
  EXPECT_EQ(d.step_s, 3);
  EXPECT_EQ(d.start_s, 99);
  EXPECT_DOUBLE_EQ(d.values[0], 2.0);
  EXPECT_DOUBLE_EQ(d.values[1], 5.0);
  EXPECT_DOUBLE_EQ(d.values[2], 7.0);
  w.values = {nan, nan, nan, nan, nan, nan, 1};
  EXPECT_TRUE(std::isnan(Downsample(w, 4).values[1]));
  // Short enough already: as it was.
  EXPECT_EQ(Downsample(w, 100).values.size(), 7U);
}

TEST(Downsample, APointStandsForTheSameSecondsInEveryRead) {
  Window a;
  a.step_s = 1;
  for (int i = 0; i < 400; ++i) a.values.push_back(i);
  a.start_s = 1000;
  Window b = a;
  // A second later: the window moved on by one.
  b.start_s = 1001;
  b.values.erase(b.values.begin());
  b.values.push_back(400);
  const auto da = Downsample(a, 100);
  const auto db = Downsample(b, 100);
  ASSERT_LE(da.values.size(), 100U);
  EXPECT_EQ(da.start_s % da.step_s, 0);
  EXPECT_EQ(db.start_s % db.step_s, 0);
  // Every point both reads have whole is the same.
  for (size_t i = 1; i + 1 < da.values.size(); ++i) {
    const auto t = da.start_s + static_cast<int64_t>(i) * da.step_s;
    const auto j = static_cast<size_t>((t - db.start_s) / db.step_s);
    if (j == 0 || j + 1 >= db.values.size()) continue;
    EXPECT_DOUBLE_EQ(da.values[i], db.values[j]) << t;
  }
}

TEST(Series, ASinkIsHandedEveryClosedBucketAndEverySilence) {
  Series s({{1, 10}, {10, 5}});
  std::vector<std::tuple<size_t, int64_t, size_t, float>> got;
  s.SetSink([&](size_t tier, int64_t first, const std::vector<float>& v) {
    got.emplace_back(tier, first, v.size(), v.front());
  });
  s.Push(100, 2.0);
  s.Push(101, 4.0);
  ASSERT_EQ(got.size(), 1U);
  EXPECT_EQ(got[0], std::make_tuple(size_t{0}, int64_t{100}, size_t{1},
                                    2.0f));
  // Four silent seconds: the closed bucket, then a run of four gaps.
  s.Push(106, 1.0);
  ASSERT_EQ(got.size(), 3U);
  EXPECT_EQ(std::get<1>(got[2]), 102);
  EXPECT_EQ(std::get<2>(got[2]), 4U);
  EXPECT_TRUE(std::isnan(std::get<3>(got[2])));
  // Into the next ten seconds: tier 1 closes its bucket as the mean.
  s.Push(110, 0.0);
  bool coarse = false;
  for (const auto& [tier, first, n, v] : got) {
    if (tier == 1) {
      coarse = true;
      EXPECT_EQ(first, 10);
      EXPECT_FLOAT_EQ(v, (2.0f + 4.0f + 1.0f) / 3.0f);
    }
  }
  EXPECT_TRUE(coarse);
}

TEST(Series, RestoredRingsReadAsTheyWereAndTheNewestJoinsTheNextSample) {
  Series a({{1, 10}});
  a.Push(100, 1.0);
  a.Push(101, 2.0);
  a.Push(102, 3.0);
  std::vector<float> ring(10, std::numeric_limits<float>::quiet_NaN());
  ring[100 % 10] = 1.0f;
  ring[101 % 10] = 2.0f;
  ring[102 % 10] = 3.0f;
  Series b({{1, 10}});
  ASSERT_TRUE(b.Restore(0, 100, 102, ring));
  EXPECT_EQ(b.Read(0, 102, 3).values, a.Read(0, 102, 3).values);
  // A ring of another size, or a second restore, is refused.
  EXPECT_FALSE(b.Restore(0, 100, 102, std::vector<float>(3)));
  Series c({{1, 10}});
  EXPECT_FALSE(c.Restore(0, 100, 102, std::vector<float>(3)));
  b.Push(102, 5.0);
  EXPECT_DOUBLE_EQ(b.Read(0, 102, 1).values[0], 4.0);
}

auto Fact(int64_t t, const std::string& src, const std::string& zone,
          const std::string& rule, int line) -> DropFact {
  DropFact f;
  f.time_s = t;
  f.src = src;
  f.zone = zone;
  f.rule = rule;
  f.line = line;
  f.dst_port = 22;
  return f;
}

TEST(DropStats, CountsBySourceZoneAndRule) {
  DropStats s;
  for (int i = 0; i < 5; ++i) s.Add(Fact(1000 + i, "a", "wan", "drop x", 7));
  for (int i = 0; i < 2; ++i) s.Add(Fact(1010, "b", "lan", "default drop", 9));
  const auto src = s.Top(DropStats::Dim::kSource, 0, 10);
  ASSERT_EQ(src.size(), 2U);
  EXPECT_EQ(src[0].key, "a");
  EXPECT_EQ(src[0].count, 5U);
  EXPECT_EQ(src[1].count, 2U);
  const auto rule = s.Top(DropStats::Dim::kRule, 0, 1);
  ASSERT_EQ(rule.size(), 1U);
  EXPECT_EQ(rule[0].key, "wan · drop x :7");
  EXPECT_EQ(s.Top(DropStats::Dim::kZone, 0, 10)[1].key, "lan");
  EXPECT_EQ(s.Total(0), 7U);
}

TEST(DropStats, ARangeLeavesOutWhatIsOlder) {
  DropStats s;
  s.Add(Fact(0, "old", "wan", "r", 1));
  s.Add(Fact(3600, "new", "wan", "r", 1));
  s.Add(Fact(3605, "new", "wan", "r", 1));
  EXPECT_EQ(s.Total(3600), 2U);
  const auto top = s.Top(DropStats::Dim::kSource, 3600, 10);
  ASSERT_EQ(top.size(), 1U);
  EXPECT_EQ(top[0].key, "new");
  EXPECT_EQ(s.Total(0), 3U);
}

TEST(DropStats, APeriodThatEndedLeavesOutWhatCameAfter) {
  DropStats s;
  s.Add(Fact(0, "old", "wan", "r", 1));
  s.Add(Fact(3600, "new", "wan", "r", 1));
  s.Add(Fact(7200, "newer", "wan", "r", 1));
  EXPECT_EQ(s.Total(0, 3600), 1U);
  EXPECT_EQ(s.Total(0, 3601), 2U);
  EXPECT_EQ(s.Total(3600, 7200), 1U);
  const auto top = s.Top(DropStats::Dim::kSource, 3600, 10, 7200);
  ASSERT_EQ(top.size(), 1U);
  EXPECT_EQ(top[0].key, "new");
}

TEST(Series, OldestIsTheFirstSecondAnyTierStillHolds) {
  Series s({{1, 10}, {10, 100}});
  EXPECT_EQ(s.Oldest(), 0);
  s.Push(1000, 1);
  EXPECT_EQ(s.Oldest(), 1000);
  // The fine ring forgets after ten seconds; the coarse one holds on.
  s.Push(1100, 1);
  EXPECT_EQ(s.Oldest(), 1000);
  s.Push(5000, 1);
  EXPECT_EQ(s.Oldest(), 4010);
}

TEST(Range, AWindowInThePastReadsATierThatStillHoldsIt) {
  const auto tiers = DefaultTiers(1);
  // An hour that ended a minute ago: the seconds.
  EXPECT_EQ(TierForWindow(tiers, 3600, 3660), 0U);
  // An hour two days ago: the seconds are gone, the minutes are not.
  EXPECT_EQ(TierForWindow(tiers, 3600, 2 * 86400), 1U);
  // An hour sixty days ago: hours.
  EXPECT_EQ(TierForWindow(tiers, 3600, 60 * 86400), 2U);
  // A week, now: minutes, as the old word had it.
  EXPECT_EQ(TierForWindow(tiers, 7 * 86400, 7 * 86400),
            TierFor(tiers, 7 * 86400));
}

TEST(DropStats, AFloodOfSourcesIsBoundedAndStillAddsUp) {
  DropStats s(/*max_minutes=*/10, /*max_keys=*/4);
  for (int i = 0; i < 100; ++i) {
    s.Add(Fact(60, "src" + std::to_string(i), "wan", "r", 1));
  }
  const auto top = s.Top(DropStats::Dim::kSource, 0, 100);
  EXPECT_EQ(top.size(), 5U);
  EXPECT_EQ(top[0].key, DropStats::kOtherKey);
  EXPECT_EQ(top[0].count, 96U);
  uint64_t sum = 0;
  for (const auto& k : top) sum += k.count;
  EXPECT_EQ(sum, 100U);
  EXPECT_EQ(s.Total(0), 100U);
}

TEST(DropStats, OldMinutesAreLetGo) {
  DropStats s(/*max_minutes=*/3, /*max_keys=*/8);
  for (int m = 0; m < 10; ++m) s.Add(Fact(m * 60, "a", "wan", "r", 1));
  EXPECT_EQ(s.Total(0), 3U);
}

TEST(DropStats, TheLastDropOfASourceIsKept) {
  DropStats s;
  s.Add(Fact(10, "a", "wan", "first", 1));
  s.Add(Fact(20, "a", "lan", "second", 2));
  const auto* last = s.LastFrom("a");
  ASSERT_NE(last, nullptr);
  EXPECT_EQ(last->rule, "second");
  EXPECT_EQ(last->zone, "lan");
  EXPECT_EQ(s.LastFrom("nobody"), nullptr);
}

TEST(DropStats, ADropWhoseRuleIsNotNamedSaysSo) {
  EXPECT_EQ(DropStats::RuleKey(Fact(0, "a", "wan", "", 0)),
            "wan · (rule not named)");
}

}  // namespace
}  // namespace einheit::adapters::fw
