/// @file test_ui_history_store.cc
/// @brief The dashboard's history on disk: kept across a restart, of a
/// fixed size, under a budget, and pruned oldest-first.

#include <unistd.h>

#include <cmath>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "adapters/fw/history_store.h"

namespace einheit::adapters::fw {
namespace {

namespace fs = std::filesystem;

class HistoryStoreTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           ("f-history-" + std::to_string(::getpid()) + "-" +
            ::testing::UnitTest::GetInstance()->current_test_info()->name());
    fs::remove_all(dir_);
  }
  void TearDown() override { fs::remove_all(dir_); }
  fs::path dir_;
};

// Small tiers, so that a ring wraps within a test.
auto Tiers() -> std::vector<TierSpec> { return {{1, 30}, {10, 12}}; }

TEST(HistoryFile, NamesAreFilesAndComeBack) {
  for (const std::string name :
       {"rx_pps", "port:lan0:rx_bps", "ctr:wan/wan_total", "zone:a b",
        "../etc/passwd", "zone:Ünï"}) {
    const auto file = HistoryFileName(name);
    EXPECT_EQ(file.find('/'), std::string::npos) << name;
    EXPECT_NE(file.substr(0, 2), "..") << name;
    EXPECT_EQ(HistorySeriesName(file), name);
  }
  EXPECT_EQ(HistorySeriesName("notes.txt"), "");
  EXPECT_EQ(HistorySeriesName("bad%Z1.hist"), "");
  EXPECT_EQ(HistorySeriesName("cut%4.hist"), "");
}

TEST(HistoryFile, ASeriesForAYearIsHalfAMegabyte) {
  const auto bytes = HistoryFileBytes(DefaultTiers(1));
  EXPECT_EQ(bytes, 16 + 3 * 32 + 4 * (86400 + 43200 + 8760));
  EXPECT_LT(bytes, 560U * 1024);
}

TEST_F(HistoryStoreTest, WhatWasWrittenIsReadBackAfterARestart) {
  Window before;
  {
    HistoryStore store(dir_.string(), 1 << 20);
    ASSERT_TRUE(store.Admits("rx_pps", Tiers()));
    auto s = store.Open("rx_pps", Tiers());
    for (int64_t t = 1000; t < 1100; ++t) {
      s.Push(t, (t % 7 == 0) ? std::nan("") : static_cast<double>(t));
    }
    s.Flush();
    before = s.Read(0, 1099, 30);
    EXPECT_EQ(store.Kept(), 1U);
    EXPECT_EQ(store.DiskBytes(), HistoryFileBytes(Tiers()));
    EXPECT_EQ(store.Error(), "");
  }
  HistoryStore again(dir_.string(), 1 << 20);
  auto s = again.Open("rx_pps", Tiers());
  const auto after = s.Read(0, 1099, 30);
  ASSERT_EQ(after.values.size(), before.values.size());
  for (size_t i = 0; i < after.values.size(); ++i) {
    if (std::isnan(before.values[i])) {
      EXPECT_TRUE(std::isnan(after.values[i])) << i;
    } else {
      EXPECT_FLOAT_EQ(after.values[i], before.values[i]) << i;
    }
  }
  // The coarse tier too, with the flushed open bucket.
  const auto coarse = s.Read(1, 1099, 120);
  EXPECT_FALSE(std::isnan(coarse.values.back()));
}

TEST_F(HistoryStoreTest, ASilenceWhileTheConsoleWasDownIsAGap) {
  {
    HistoryStore store(dir_.string(), 1 << 20);
    auto s = store.Open("conns", Tiers());
    for (int64_t t = 0; t < 10; ++t) s.Push(t, 5.0);
  }
  HistoryStore again(dir_.string(), 1 << 20);
  auto s = again.Open("conns", Tiers());
  // Back twenty seconds later.
  for (int64_t t = 25; t < 28; ++t) s.Push(t, 9.0);
  const auto w = s.Read(0, 27, 28);
  EXPECT_FLOAT_EQ(w.values[5], 5.0);
  EXPECT_TRUE(std::isnan(w.values[15]));
  EXPECT_FLOAT_EQ(w.values[26], 9.0);
}

TEST_F(HistoryStoreTest, TheFileNeverGrowsAndTheRingWraps) {
  HistoryStore store(dir_.string(), 1 << 20);
  auto s = store.Open("x", Tiers());
  const auto path = dir_ / HistoryFileName("x");
  const auto size = fs::file_size(path);
  for (int64_t t = 0; t < 1000; ++t) s.Push(t, static_cast<double>(t));
  EXPECT_EQ(fs::file_size(path), size);
  HistoryStore again(dir_.string(), 1 << 20);
  auto r = again.Open("x", Tiers());
  // The newest thirty seconds, the oldest overwritten.
  const auto w = r.Read(0, 998, 30);
  EXPECT_FLOAT_EQ(w.values.back(), 998.0);
  EXPECT_FLOAT_EQ(w.values.front(), 969.0);
}

TEST_F(HistoryStoreTest, AFileOfOtherTiersIsMadeAgain) {
  {
    HistoryStore store(dir_.string(), 1 << 20);
    auto s = store.Open("x", Tiers());
    for (int64_t t = 0; t < 10; ++t) s.Push(t, 1.0);
  }
  HistoryStore again(dir_.string(), 1 << 20);
  auto s = again.Open("x", {{2, 30}});
  for (double v : s.Read(0, 9, 10).values) EXPECT_TRUE(std::isnan(v));
  EXPECT_EQ(fs::file_size(dir_ / HistoryFileName("x")),
            HistoryFileBytes({{2, 30}}));
}

TEST_F(HistoryStoreTest, AGarbledFileIsNotBelieved) {
  fs::create_directories(dir_);
  std::ofstream(dir_ / HistoryFileName("x")) << "not a history";
  HistoryStore store(dir_.string(), 1 << 20);
  auto s = store.Open("x", Tiers());
  for (double v : s.Read(0, 9, 10).values) EXPECT_TRUE(std::isnan(v));
}

TEST_F(HistoryStoreTest, TheBudgetHoldsANewSeriesOut) {
  const auto one = HistoryFileBytes(Tiers());
  HistoryStore store(dir_.string(), 2 * one + 10);
  EXPECT_TRUE(store.Admits("a", Tiers()));
  store.Open("a", Tiers());
  EXPECT_TRUE(store.Admits("b", Tiers()));
  store.Open("b", Tiers());
  EXPECT_FALSE(store.Admits("c", Tiers()));
  // One it already has stays admitted.
  EXPECT_TRUE(store.Admits("a", Tiers()));
  EXPECT_LE(store.DiskBytes(), store.Budget());
}

TEST_F(HistoryStoreTest, OverTheBudgetAtStartTheLeastRecentGoFirst) {
  const auto one = HistoryFileBytes(Tiers());
  {
    HistoryStore store(dir_.string(), 10 * one);
    for (const char* n : {"old", "mid", "new"}) {
      auto s = store.Open(n, Tiers());
      s.Push(1, 1.0);
      s.Push(2, 1.0);
    }
  }
  const auto now = fs::file_time_type::clock::now();
  fs::last_write_time(dir_ / HistoryFileName("old"),
                      now - std::chrono::hours(48));
  fs::last_write_time(dir_ / HistoryFileName("mid"),
                      now - std::chrono::hours(24));
  // A smaller budget: room for two.
  HistoryStore store(dir_.string(), 2 * one + 1);
  EXPECT_FALSE(fs::exists(dir_ / HistoryFileName("old")));
  EXPECT_TRUE(fs::exists(dir_ / HistoryFileName("mid")));
  EXPECT_TRUE(fs::exists(dir_ / HistoryFileName("new")));
  EXPECT_EQ(store.DiskBytes(), 2 * one);
}

TEST_F(HistoryStoreTest, OnlyItsOwnFilesAreCountedOrRemoved) {
  fs::create_directories(dir_);
  std::ofstream(dir_ / "README") << std::string(4096, 'x');
  HistoryStore store(dir_.string(), 10);
  EXPECT_TRUE(fs::exists(dir_ / "README"));
  EXPECT_EQ(store.DiskBytes(), 0U);
}

}  // namespace
}  // namespace einheit::adapters::fw
