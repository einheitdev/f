/// @file test_ui_rotating_log.cc
/// @brief The console's rotating record file: it rotates at a size into
/// gzip generations, keeps as many as it is told, loses no line however
/// many threads write, and is read across the generations.

#include <unistd.h>

#include <filesystem>
#include <format>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include "adapters/fw/rotating_log.h"

namespace einheit::adapters::fw {
namespace {

namespace fs = std::filesystem;

class RotatingLogTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           ("f-rotate-" + std::to_string(::getpid()) + "-" +
            ::testing::UnitTest::GetInstance()->current_test_info()->name());
    fs::remove_all(dir_);
    fs::create_directories(dir_);
  }
  void TearDown() override { fs::remove_all(dir_); }
  auto Path() const -> std::string { return (dir_ / "changes.jsonl").string(); }
  fs::path dir_;
};

TEST_F(RotatingLogTest, ItRotatesAtItsSizeAndCompresses) {
  RotatingLog log(Path(), [] { return RotationLimits{1000, 3}; });
  for (int i = 0; i < 100; ++i) {
    ASSERT_TRUE(log.Append(std::format("{{\"n\": {}, \"pad\": \"{}\"}}", i,
                                       std::string(40, 'x'))));
  }
  const auto files = log.Files();
  ASSERT_GE(files.size(), 2U);
  EXPECT_EQ(files[0], Path());
  EXPECT_EQ(files[1], Path() + ".1.gz");
  // The live file stays near its limit; a generation is compressed.
  EXPECT_LT(fs::file_size(Path()), 1100U);
  const auto gen = ReadGzip(Path() + ".1.gz");
  EXPECT_NE(gen.find("\"n\""), std::string::npos);
  EXPECT_LT(fs::file_size(Path() + ".1.gz"), gen.size());
}

TEST_F(RotatingLogTest, OnlyKeepGenerationsStay) {
  RotatingLog log(Path(), [] { return RotationLimits{200, 2}; });
  for (int i = 0; i < 500; ++i) log.Append(std::string(50, 'a'));
  EXPECT_TRUE(fs::exists(Path() + ".1.gz"));
  EXPECT_TRUE(fs::exists(Path() + ".2.gz"));
  EXPECT_FALSE(fs::exists(Path() + ".3.gz"));
  EXPECT_LE(log.Files().size(), 3U);
}

TEST_F(RotatingLogTest, ReadersReadAcrossGenerationsNewestFirst) {
  RotatingLog log(Path(), [] { return RotationLimits{300, 10}; });
  for (int i = 0; i < 60; ++i) {
    log.Append(std::format("line {:03} {}", i, std::string(30, 'z')));
  }
  ASSERT_GE(log.Files().size(), 3U);
  const auto tail = log.Tail(40);
  ASSERT_EQ(tail.size(), 40U);
  for (int i = 0; i < 40; ++i) {
    EXPECT_TRUE(tail[static_cast<size_t>(i)].starts_with(
        std::format("line {:03} ", 59 - i)));
  }
}

TEST_F(RotatingLogTest, NoLineIsLostUnderConcurrentWrites) {
  // Small limits so rotation happens all the time under the writers.
  RotatingLog log(Path(), [] { return RotationLimits{2048, 1000}; });
  constexpr int kThreads = 8;
  constexpr int kEach = 400;
  std::vector<std::thread> writers;
  for (int t = 0; t < kThreads; ++t) {
    writers.emplace_back([&log, t] {
      for (int i = 0; i < kEach; ++i) log.Append(std::format("{}-{}", t, i));
    });
  }
  for (auto& w : writers) w.join();
  const auto all = log.Tail(kThreads * kEach + 10);
  std::set<std::string> seen(all.begin(), all.end());
  EXPECT_EQ(all.size(), static_cast<size_t>(kThreads * kEach));
  EXPECT_EQ(seen.size(), static_cast<size_t>(kThreads * kEach));
  EXPECT_GT(log.Files().size(), 5U);
}

TEST_F(RotatingLogTest, ALimitChangedCountsAtTheNextEntry) {
  uint64_t max = 1 << 20;
  RotatingLog log(Path(), [&] { return RotationLimits{max, 3}; });
  for (int i = 0; i < 50; ++i) log.Append(std::string(100, 'b'));
  EXPECT_EQ(log.Files().size(), 1U);
  max = 100;
  log.Append("x");
  EXPECT_EQ(log.Files().size(), 2U);
  EXPECT_GT(log.Bytes(), 0U);
}

TEST(Gzip, RoundTrip) {
  const auto path = (fs::temp_directory_path() /
                     ("f-gz-" + std::to_string(::getpid())))
                        .string();
  ASSERT_TRUE(WriteGzip(path, "one\ntwo\n"));
  EXPECT_EQ(ReadGzip(path), "one\ntwo\n");
  fs::remove(path);
  EXPECT_EQ(ReadGzip(path), "");
}

}  // namespace
}  // namespace einheit::adapters::fw
