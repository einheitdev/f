/// @file test_watcher.cc
/// @brief Unit tests for the file watcher.
///
/// Exercises WatcherCheckOnce directly so tests don't depend on
/// the polling interval; also runs the live thread briefly to
/// verify end-to-end signalling.

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <format>
#include <string_view>
#include <fstream>
#include <thread>

#include "f/watcher.h"

namespace f {
namespace {

// Named per test, not one shared path. Every test here used the
// same file, so under `ctest -j` two of them would touch, stat and
// delete each other's source and the failures looked like watcher
// bugs. The name is the test's own, which also makes a leftover
// file say which test left it.
auto MakeTempSource(std::string_view name) -> std::filesystem::path {
  auto p = std::filesystem::temp_directory_path()
         / std::format("fwl_watcher_{}.fw", name);
  std::ofstream(p) << "default drop\n";
  return p;
}

auto Touch(const std::filesystem::path& p,
           std::chrono::seconds offset) -> void {
  auto now = std::filesystem::file_time_type::clock::now();
  std::filesystem::last_write_time(p, now + offset);
}

TEST(WatcherTest, InitRejectsEmptyPaths) {
  Watcher w;
  auto r = WatcherInit(
      w, "", "/tmp/out", std::chrono::seconds(5));
  EXPECT_FALSE(r);
  EXPECT_EQ(r.error().code,
            WatcherError::kInvalidConfig);
}

TEST(WatcherTest, InitFailsIfSourceMissing) {
  Watcher w;
  auto r = WatcherInit(
      w, "/nonexistent/missing.fw",
      "/tmp/out", std::chrono::seconds(5));
  EXPECT_FALSE(r);
  EXPECT_EQ(r.error().code,
            WatcherError::kSourceNotFound);
}

TEST(WatcherTest, CheckOnceFiresOnMtimeChange) {
  auto src = MakeTempSource("CheckOnceFiresOnMtimeChange");
  Watcher w;
  ASSERT_TRUE(WatcherInit(
      w, src.string(), "/tmp/f_watcher_out",
      std::chrono::seconds(5)));
  // Baseline: no change.
  EXPECT_FALSE(WatcherCheckOnce(w));
  EXPECT_FALSE(w.reload_requested.load());

  // Bump mtime: should fire.
  Touch(src, std::chrono::seconds(10));
  EXPECT_TRUE(WatcherCheckOnce(w));
  EXPECT_TRUE(w.reload_requested.load());

  // Subsequent check with no further change: no fire.
  EXPECT_FALSE(WatcherCheckOnce(w));

  std::filesystem::remove(src);
}

// A policy directory whose main.fw imports files of any name: a change
// in one of them, a new one and one taken away are each a change of
// the policy.
TEST(WatcherTest, APolicyDirectorysImportedFilesAreWatched) {
  namespace fs = std::filesystem;
  const auto dir = fs::temp_directory_path() / "fwl_watcher_imports";
  fs::remove_all(dir);
  fs::create_directories(dir / "servers" / "inner");
  std::ofstream(dir / "main.fw") << "import \"servers/inner/web.fw\"\n";
  std::ofstream(dir / "servers" / "inner" / "web.fw") << "default drop\n";
  Watcher w;
  ASSERT_TRUE(WatcherInit(w, dir.string(), "/tmp/f_watcher_out",
                          std::chrono::seconds(5)));
  EXPECT_FALSE(WatcherCheckOnce(w));
  // The imported file's text, at the same size and time.
  const auto web = dir / "servers" / "inner" / "web.fw";
  const auto when = fs::last_write_time(web);
  std::ofstream(web) << "default pass\n";
  fs::last_write_time(web, when);
  EXPECT_TRUE(WatcherCheckOnce(w));
  EXPECT_FALSE(WatcherCheckOnce(w));
  // A new file.
  std::ofstream(dir / "servers" / "office.fw") << "# soon\n";
  EXPECT_TRUE(WatcherCheckOnce(w));
  // A file taken away.
  fs::remove(dir / "servers" / "office.fw");
  EXPECT_TRUE(WatcherCheckOnce(w));
  EXPECT_FALSE(WatcherCheckOnce(w));
  fs::remove_all(dir);
}

TEST(WatcherTest, ConsumeReloadClearsFlag) {
  auto src = MakeTempSource("ConsumeReloadClearsFlag");
  Watcher w;
  ASSERT_TRUE(WatcherInit(
      w, src.string(), "/tmp/f_watcher_out",
      std::chrono::seconds(5)));

  Touch(src, std::chrono::seconds(10));
  WatcherCheckOnce(w);

  EXPECT_TRUE(WatcherConsumeReload(w));
  // Second consume returns false — flag was cleared.
  EXPECT_FALSE(WatcherConsumeReload(w));
  EXPECT_FALSE(w.reload_requested.load());

  std::filesystem::remove(src);
}

TEST(WatcherTest, LiveThreadDetectsChange) {
  auto src = MakeTempSource("LiveThreadDetectsChange");
  Watcher w;
  ASSERT_TRUE(WatcherInit(
      w, src.string(), "/tmp/f_watcher_out",
      std::chrono::seconds(1)));

  WatcherStart(w);
  // Poll is 100ms-sliced, interval 1s.
  std::this_thread::sleep_for(
      std::chrono::milliseconds(300));
  EXPECT_FALSE(w.reload_requested.load());

  Touch(src, std::chrono::seconds(10));

  // Wait up to 2s for the thread to observe the change.
  auto deadline = std::chrono::steady_clock::now()
                + std::chrono::seconds(2);
  while (std::chrono::steady_clock::now() < deadline) {
    if (w.reload_requested.load()) break;
    std::this_thread::sleep_for(
        std::chrono::milliseconds(50));
  }
  EXPECT_TRUE(w.reload_requested.load());

  WatcherStop(w);
  std::filesystem::remove(src);
}

// `set autoreload` stops and restarts this thread at runtime. Both
// halves need to survive the cycle: a watcher that only works the
// first time it is started would leave a box reporting "autoreload
// on" while nothing was ever reloaded again.
TEST(WatcherRestartTest, ItStillDetectsChangesAfterAStopAndStart) {
  auto src = MakeTempSource("ItStillDetectsChangesAfterAStopAndStart");
  Watcher w;
  ASSERT_TRUE(WatcherInit(w, src.string(), "/tmp",
                          std::chrono::seconds{1}).has_value());
  WatcherStart(w);
  EXPECT_TRUE(w.running.load());
  WatcherStop(w);
  EXPECT_FALSE(w.running.load());

  // What the interval-change path does between the two calls.
  w.interval = std::chrono::seconds{1};
  WatcherStart(w);
  EXPECT_TRUE(w.running.load());

  Touch(src, std::chrono::seconds{10});
  std::ofstream(src, std::ios::app) << "allow tcp 22\n";
  bool seen = false;
  for (int i = 0; i < 50 && !seen; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    seen = WatcherConsumeReload(w);
  }
  WatcherStop(w);
  EXPECT_TRUE(seen);
  std::filesystem::remove(src);
}

// Why `set autoreload on` re-baselines instead of just starting the
// thread. A box booted with watch.enabled false never ran
// WatcherInit, and an unbaselined watcher reads every file as
// changed -- so turning autoreload on would itself reload a policy
// nobody had touched.
TEST(WatcherRestartTest, AnUnbaselinedWatcherReadsNoChangeAsChange) {
  auto src = MakeTempSource("AnUnbaselinedWatcherReadsNoChangeAsChange");
  Watcher w;
  w.source_path = src.string();
  w.compiled_dir = "/tmp";
  EXPECT_TRUE(WatcherCheckOnce(w));

  // WatcherInit is what makes it quiet, and it is what the control
  // command calls before starting the thread.
  Watcher w2;
  ASSERT_TRUE(WatcherInit(w2, src.string(), "/tmp",
                          std::chrono::seconds{1}).has_value());
  EXPECT_FALSE(WatcherCheckOnce(w2));
  std::filesystem::remove(src);
}

TEST(WatcherRestartTest, StoppingTwiceIsNotAnError) {
  // `set autoreload off` on a box where it is already off takes this
  // path, and it must not join an unjoinable thread.
  Watcher w;
  auto src = MakeTempSource("StoppingTwiceIsNotAnError");
  ASSERT_TRUE(WatcherInit(w, src.string(), "/tmp",
                          std::chrono::seconds{1}).has_value());
  WatcherStop(w);
  WatcherStop(w);
  EXPECT_FALSE(w.running.load());
}

}  // namespace
}  // namespace f
