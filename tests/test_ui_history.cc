/// @file test_ui_history.cc
/// @brief The dashboard's history: rates from counters, the rings and
/// their coarser tiers, and the drop counts.
///
/// What these pin is what a plot would otherwise get quietly wrong: a
/// counter that starts again must not become a spike, a second nothing
/// was sampled in must not read as zero or as the value before it, and
/// a ring that wrapped must not hand back what it held a lap ago.

#include <cmath>
#include <string>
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

TEST(Tiers, ADayAtFallingResolution) {
  const auto t = DefaultTiers(1);
  ASSERT_EQ(t.size(), 3U);
  EXPECT_EQ(t[0].step_s * static_cast<int>(t[0].capacity), 900);
  EXPECT_EQ(t[1].step_s * static_cast<int>(t[1].capacity), 6 * 3600);
  EXPECT_EQ(t[2].step_s * static_cast<int>(t[2].capacity), 24 * 3600);
  // A slower sampler keeps the same quarter of an hour in fewer points.
  const auto slow = DefaultTiers(5);
  EXPECT_EQ(slow[0].step_s, 5);
  EXPECT_EQ(slow[0].capacity, 180U);
  EXPECT_EQ(DefaultTiers(0)[0].step_s, 1);
}

TEST(Range, EachWordSelectsATierThatHoldsIt) {
  const auto tiers = DefaultTiers(1);
  for (const char* word : {"15m", "1h", "6h", "24h"}) {
    const auto r = ParseRange(word);
    EXPECT_EQ(r.word, word);
    ASSERT_LT(r.tier, tiers.size());
    EXPECT_LE(r.span_s, tiers[r.tier].step_s *
                            static_cast<int64_t>(tiers[r.tier].capacity))
        << word;
  }
  EXPECT_EQ(ParseRange("").word, "1h");
  EXPECT_EQ(ParseRange("7 years").word, "1h");
  EXPECT_EQ(ParseRange("", "15m").word, "15m");
  EXPECT_EQ(ParseRange("x", "also wrong").word, "1h");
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
