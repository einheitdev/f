/// @file test_observe.cc
/// @brief Reload outcomes and tallies by name (f/observe.h), and that
/// both reload entry points record what they did.

#include <gtest/gtest.h>

#include <unistd.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/engine.h"
#include "f/observe.h"
#include "f/reload.h"

namespace f {
namespace {

namespace fs = std::filesystem;

TEST(ProcessFacts, AStatLineIsReadPastItsCommandName) {
  // The command holds a space and a ')': the fields start after the
  // last ')'. utime 250 + stime 150 ticks, starttime 1000, vsize, rss.
  const std::string stat =
      "42 (f d) x) S 1 42 42 0 -1 4194560 100 0 0 0 250 150 0 0 20 0 "
      "4 0 1000 123456789 300 18446744073709551615";
  auto p = ParseProcStat(stat, 100, 4096, 1700000000.0);
  EXPECT_DOUBLE_EQ(p.cpu_seconds, 4.0);
  EXPECT_DOUBLE_EQ(p.start_time_s, 1700000010.0);
  EXPECT_EQ(p.virtual_bytes, 123456789u);
  EXPECT_EQ(p.resident_bytes, 300u * 4096u);
}

TEST(ProcessFacts, NotAStatLineIsZeros) {
  auto p = ParseProcStat("nonsense", 100, 4096, 1.0);
  EXPECT_EQ(p.cpu_seconds, 0);
  EXPECT_EQ(p.resident_bytes, 0u);
}

TEST(ProcessFacts, ThisProcessHasSomeMemoryAndDescriptors) {
  auto j = SelfProcessJson();
  EXPECT_GT(j["resident_bytes"].get<uint64_t>(), 0u);
  EXPECT_GT(j["open_fds"].get<int64_t>(), 0);
  EXPECT_GT(j["start_time_s"].get<double>(), 0);
}

TEST(RecordReload, ASuccessCountsAndClearsTheLastError) {
  ReloadStats s;
  RecordReload(s, {.kind = ReloadKind::kLoad, .load_ms = 12.5,
                   .error = "refused"},
               100);
  EXPECT_EQ(s.failed, 1u);
  EXPECT_EQ(s.ok, 0u);
  EXPECT_EQ(s.last_error, "refused");
  EXPECT_EQ(s.last_ok_s, 0);
  EXPECT_EQ(s.last_attempt_s, 100);
  RecordReload(s, {.kind = ReloadKind::kLoad, .load_ms = 40.0}, 160);
  EXPECT_EQ(s.ok, 1u);
  EXPECT_EQ(s.failed, 1u);
  EXPECT_EQ(s.last_ok_s, 160);
  EXPECT_DOUBLE_EQ(s.last_load_ms, 40.0);
  EXPECT_TRUE(s.last_error.empty());
  // A load compiles nothing here.
  EXPECT_EQ(s.compiles, 0u);
}

TEST(RecordReload, ACompileIsCountedWhetherOrNotItWorked) {
  ReloadStats s;
  RecordReload(s, {.kind = ReloadKind::kCompile, .compile_ms = 900,
                   .compile_failed = true, .error = "syntax"},
               5);
  RecordReload(s, {.kind = ReloadKind::kCompile, .compile_ms = 800,
                   .load_ms = 30},
               6);
  EXPECT_EQ(s.compiles, 2u);
  EXPECT_EQ(s.compile_failed, 1u);
  EXPECT_EQ(s.ok, 1u);
  EXPECT_EQ(s.failed, 1u);
  EXPECT_DOUBLE_EQ(s.last_compile_ms, 800);
}

TEST(ReloadStatsToJson, NamesEveryFieldAndRoundsTheTimes) {
  ReloadStats s;
  RecordReload(s, {.kind = ReloadKind::kCompile, .compile_ms = 1.234,
                   .load_ms = 9.876},
               42);
  const auto j = ReloadStatsToJson(s);
  for (const char* k :
       {"ok", "failed", "compiles", "compile_failed", "last_compile_ms",
        "last_load_ms", "last_ok_s", "last_attempt_s", "last_error"}) {
    EXPECT_TRUE(j.contains(k)) << k;
  }
  EXPECT_DOUBLE_EQ(j["last_compile_ms"].get<double>(), 1.2);
  EXPECT_DOUBLE_EQ(j["last_load_ms"].get<double>(), 9.9);
  EXPECT_EQ(j["last_ok_s"], 42);
}

TEST(NameSlots, NamesSlotForSlot) {
  const std::vector<uint64_t> v = {1, 2, 3, 4, 5, 6};
  const auto j = NameSlots(kSvcStatNames, v);
  EXPECT_EQ(j["translated"], 1u);
  EXPECT_EQ(j["error"], 6u);
  // A six-slot map is a bundle without origins: no `filtered`, rather
  // than a `filtered` of zero that was never counted.
  EXPECT_FALSE(j.contains("filtered"));
}

TEST(NameSlots, TheSeventhServicesSlotIsFiltered) {
  const std::vector<uint64_t> v = {0, 0, 0, 0, 0, 0, 7};
  EXPECT_EQ(NameSlots(kSvcStatNames, v)["filtered"], 7u);
}

TEST(NameSlots, TheEighthAndNinthServicesSlotsAreMovedAndClash) {
  const std::vector<uint64_t> v = {0, 0, 0, 0, 0, 0, 0, 8, 9};
  const auto j = NameSlots(kSvcStatNames, v);
  EXPECT_EQ(j["moved"], 8u);
  EXPECT_EQ(j["clash"], 9u);
  EXPECT_EQ(j.size(), 9u);
}

TEST(NameSlots, ASlotThisDaemonCannotNameIsLeftOut) {
  const std::vector<uint64_t> v = {1, 2, 3, 4, 5, 6, 7, 8};
  const auto j = NameSlots(kSockStatNames, v);
  EXPECT_EQ(j.size(), std::size(kSockStatNames));
  EXPECT_EQ(j["other_netns"], 6u);
}

TEST(ReadPerCpuSlots, NoMapIsNoSlots) {
  EXPECT_TRUE(ReadPerCpuSlots(-1).empty());
}

TEST(ReloadEntryPoints, ARefusedLoadIsAFailedReload) {
  const auto base = fs::temp_directory_path() /
                    ("f_obs_load_" + std::to_string(::getpid()));
  fs::create_directories(base / "compiled");
  Engine e;
  e.watcher.compiled_dir = (base / "compiled").string();
  ASSERT_FALSE(LoadCompiledBundle(e, "nope").has_value());
  EXPECT_EQ(e.reloads.failed, 1u);
  EXPECT_EQ(e.reloads.ok, 0u);
  EXPECT_EQ(e.reloads.compiles, 0u);
  EXPECT_NE(e.reloads.last_error.find("no manifest.json"),
            std::string::npos);
  EXPECT_GT(e.reloads.last_attempt_s, 0);
  fs::remove_all(base);
}

TEST(ReloadEntryPoints, AFailedCompileIsAFailedCompileAndReload) {
  const auto base = fs::temp_directory_path() /
                    ("f_obs_compile_" + std::to_string(::getpid()));
  fs::create_directories(base / "compiled");
  std::ofstream(base / "rules.fw") << "@xdp(lo)\ndefault drop\n";
  Engine e;
  e.watcher.compiled_dir = (base / "compiled").string();
  e.watcher.source_path = (base / "rules.fw").string();
  e.watcher.fwl_path = "/nonexistent/fwl";
  ASSERT_FALSE(ReloadFromSource(e).has_value());
  EXPECT_EQ(e.reloads.compiles, 1u);
  EXPECT_EQ(e.reloads.compile_failed, 1u);
  EXPECT_EQ(e.reloads.failed, 1u);
  EXPECT_EQ(e.reloads.ok, 0u);
  fs::remove_all(base);
}

}  // namespace
}  // namespace f
