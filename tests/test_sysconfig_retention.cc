/// @file test_sysconfig_retention.cc
/// @brief logging.retention: its bounds, journald's drop-in, what each
/// category takes, and pruning the snapshots a revert still needs.

#include <unistd.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>

#include <gtest/gtest.h>

#include "f/sysconfig/edit.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/retention.h"
#include "f/sysconfig/validate.h"

namespace f::sysconfig {
namespace {

namespace fs = std::filesystem;

constexpr const char* kBase =
    "zones:\n  lan: {}\n"
    "interfaces:\n  lan0:\n    mac: \"52:54:00:aa:bb:02\"\n"
    "    zone: lan\n    address: 192.168.0.1/24\n";

auto Parse(const std::string& text) -> SystemConfig {
  auto got = ParseSystemConfigString(text);
  EXPECT_TRUE(got.has_value());
  return got.value_or(SystemConfig{});
}

TEST(Retention, DefaultsAndWhatIsSaid) {
  const auto d = ResolveRetention({});
  EXPECT_EQ(d.journal_mb, 200);
  EXPECT_EQ(d.journal_days, 90);
  EXPECT_EQ(d.snapshots, 100);
  const auto cfg = Parse(std::string(kBase) +
                         "logging:\n  retention:\n    journal_mb: 400\n"
                         "    keep: 9\n");
  EXPECT_TRUE(cfg.retention.stated);
  const auto l = ResolveRetention(cfg.retention);
  EXPECT_EQ(l.journal_mb, 400);
  EXPECT_EQ(l.keep, 9);
  EXPECT_EQ(l.file_mb, 4);
}

TEST(Retention, OutOfBoundsIsRefused) {
  for (const char* bad : {"journal_mb: 1", "journal_days: -1",
                          "file_mb: 999", "keep: 51", "snapshots: 1"}) {
    const auto cfg = Parse(std::string(kBase) + "logging:\n  retention:\n"
                                                "    " + bad + "\n");
    bool refused = false;
    for (const auto& d : Validate(cfg).diagnostics) {
      refused = refused || d.code == "SC075";
    }
    EXPECT_TRUE(refused) << bad;
  }
  EXPECT_FALSE(ParseSystemConfigString(
      std::string(kBase) + "logging:\n  retention:\n    years: 2\n"));
}

TEST(Retention, JournaldIsToldEveryCap) {
  RetentionLimits l;
  l.journal_mb = 300;
  l.journal_days = 30;
  const auto text = PlanJournald(l);
  for (const char* want :
       {"Compress=yes\n", "SystemMaxUse=300M\n", "SystemMaxFileSize=30M\n",
        "SystemKeepFree=512M\n", "MaxRetentionSec=30day\n",
        "RateLimitBurst=0\n", "Storage=persistent\n"}) {
    EXPECT_NE(text.find(want), std::string::npos) << want;
  }
}

TEST(Retention, TheEditKeepsTheCollectorsAndTheCollectorsKeepIt) {
  LogRetention r;
  r.journal_mb = 300;
  auto doc = SetLogRemote(kBase, "10.0.0.5", 514, "udp");
  ASSERT_TRUE(doc.has_value());
  auto with = SetLogRetention(*doc, r);
  ASSERT_TRUE(with.has_value()) << with.error();
  auto cfg = Parse(*with);
  EXPECT_EQ(cfg.retention.journal_mb, 300);
  ASSERT_EQ(cfg.log_targets.size(), 1U);
  // The last collector goes; the retention stays.
  auto gone = ClearLogRemote(*with, "10.0.0.5");
  ASSERT_TRUE(gone.has_value());
  cfg = Parse(*gone);
  EXPECT_TRUE(cfg.log_targets.empty());
  EXPECT_EQ(cfg.retention.journal_mb, 300);
  // Back to the defaults: no section left.
  auto none = SetLogRetention(*gone, LogRetention{});
  ASSERT_TRUE(none.has_value());
  EXPECT_EQ(none->find("logging:"), std::string::npos) << *none;
  r.keep = 999;
  EXPECT_FALSE(SetLogRetention(kBase, r).has_value());
}

class SnapshotTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           ("f-snap-" + std::to_string(::getpid()) + "-" +
            ::testing::UnitTest::GetInstance()->current_test_info()->name());
    fs::remove_all(dir_);
    fs::create_directories(dir_ / "snapshots");
  }
  void TearDown() override { fs::remove_all(dir_); }
  auto Put(const std::string& digest, int hours_old) -> void {
    const auto p = dir_ / "snapshots" / (digest + ".yaml");
    std::ofstream(p) << "zones: {}\n";
    fs::last_write_time(
        p, fs::file_time_type::clock::now() - std::chrono::hours(hours_old));
  }
  auto Has(const std::string& digest) const -> bool {
    return fs::exists(dir_ / "snapshots" / (digest + ".yaml"));
  }
  fs::path dir_;
};

TEST_F(SnapshotTest, WhatTheHistoryOrAWindowNamesIsKept) {
  Put("00000000000000a1", 100);
  Put("00000000000000a2", 90);
  Put("00000000000000a3", 80);
  Put("00000000000000a4", 70);
  Put("00000000000000a5", 1);
  Put("00000000000000a6", 2);
  std::ofstream(dir_ / "snapshots" / "baseline") << "00000000000000a1\n";
  // The commit history names a3; a pending window's rollback names a2.
  std::ofstream(dir_ / "history.log")
      << "commit 4 system.config=00000000000000a3\n";
  std::ofstream(dir_ / "pending.json")
      << "{\"rollback\": \"00000000000000a2\"}\n";
  std::ofstream(dir_ / "snapshots" / "notes.txt") << "kept";
  const auto pruned = PruneSnapshots(
      (dir_ / "snapshots").string(), 2,
      DigestsNamedIn(dir_.string(), (dir_ / "snapshots").string()));
  EXPECT_TRUE(Has("00000000000000a1")) << "the baseline";
  EXPECT_TRUE(Has("00000000000000a2")) << "a window's rollback";
  EXPECT_TRUE(Has("00000000000000a3")) << "in the history";
  EXPECT_FALSE(Has("00000000000000a4")) << "nobody's";
  EXPECT_TRUE(Has("00000000000000a5")) << "among the newest";
  EXPECT_TRUE(Has("00000000000000a6")) << "among the newest";
  EXPECT_EQ(pruned.removed, std::vector<std::string>{"00000000000000a4"});
  EXPECT_TRUE(fs::exists(dir_ / "snapshots" / "notes.txt"));
}

TEST_F(SnapshotTest, ASnapshotFileIsNotItsOwnReference) {
  Put("00000000000000b1", 10);
  Put("00000000000000b2", 5);
  // The snapshot directory is skipped when looking for names, or every
  // snapshot would keep itself.
  const auto named =
      DigestsNamedIn(dir_.string(), (dir_ / "snapshots").string());
  EXPECT_FALSE(named("00000000000000b1"));
  PruneSnapshots((dir_ / "snapshots").string(), 1, named);
  EXPECT_FALSE(Has("00000000000000b1"));
  EXPECT_TRUE(Has("00000000000000b2"));
}

TEST_F(SnapshotTest, DiskUseSumsEachCategory) {
  const auto root = dir_.string();
  fs::create_directories(dir_ / "var/log/journal/x");
  std::ofstream(dir_ / "var/log/journal/x/system.journal")
      << std::string(1000, 'j');
  fs::create_directories(dir_ / "var/lib/f/ui");
  std::ofstream(dir_ / "var/lib/f/ui/changes.jsonl") << std::string(10, 'c');
  std::ofstream(dir_ / "var/lib/f/ui/changes.jsonl.1.gz")
      << std::string(5, 'g');
  RetentionLimits l;
  l.journal_mb = 1;
  const auto use = DiskUse(l, root);
  for (const auto& c : use) {
    if (c.name == "journal") {
      EXPECT_EQ(c.bytes, 1000U);
      EXPECT_EQ(c.limit, 1U << 20);
    }
    if (c.name == "changes") EXPECT_EQ(c.bytes, 15U);
  }
  EXPECT_FALSE(DiskTight(use, 1ULL << 40, l));
  EXPECT_TRUE(DiskTight(use, 1ULL << 20, l));
  auto full = use;
  full[0].bytes = full[0].limit;
  EXPECT_TRUE(DiskTight(full, 1ULL << 40, l));
}

}  // namespace
}  // namespace f::sysconfig
