/// @file test_config.cc
/// @brief Tests for fd.yaml parser.

#include <gtest/gtest.h>

#include <chrono>

#include <filesystem>
#include <fstream>
#include <iterator>
#include "f/config.h"

namespace f {
namespace {

TEST(ConfigTest, EmptyDocumentGivesDefaults) {
  auto r = ParseConfigString("");
  ASSERT_TRUE(r);
  EXPECT_EQ(r->socket_addr, "ipc:///tmp/fd-control.sock");
  EXPECT_EQ(r->pin_path, "/sys/fs/bpf/f");
  EXPECT_EQ(r->log_level, "info");
  EXPECT_FALSE(r->watch_enabled);
  EXPECT_EQ(r->watch_interval, std::chrono::seconds(5));
  EXPECT_TRUE(r->interfaces.empty());
}

TEST(ConfigTest, TopLevelScalars) {
  auto r = ParseConfigString(R"(
socket: tcp://0.0.0.0:9000
pin_path: /sys/fs/bpf/myfw
log_level: debug
)");
  ASSERT_TRUE(r);
  EXPECT_EQ(r->socket_addr, "tcp://0.0.0.0:9000");
  EXPECT_EQ(r->pin_path, "/sys/fs/bpf/myfw");
  EXPECT_EQ(r->log_level, "debug");
}

TEST(ConfigTest, InterfacesArray) {
  auto r = ParseConfigString(R"(
interfaces:
  - eth0
  - wlan0
  - lo
)");
  ASSERT_TRUE(r);
  ASSERT_EQ(r->interfaces.size(), 3u);
  EXPECT_EQ(r->interfaces[0], "eth0");
  EXPECT_EQ(r->interfaces[2], "lo");
}

TEST(ConfigTest, WatchSection) {
  auto r = ParseConfigString(R"(
watch:
  enabled: true
  interval: 10s
  source: /etc/f/rules.fw
  compiled_dir: /usr/share/f/compiled
  fwl: /usr/local/bin/fwl
)");
  ASSERT_TRUE(r);
  EXPECT_TRUE(r->watch_enabled);
  EXPECT_EQ(r->watch_interval, std::chrono::seconds(10));
  EXPECT_EQ(r->watch_source, "/etc/f/rules.fw");
  EXPECT_EQ(r->watch_compiled_dir,
            "/usr/share/f/compiled");
  EXPECT_EQ(r->watch_fwl, "/usr/local/bin/fwl");
}

TEST(ConfigTest, IntervalUnitless) {
  auto r = ParseConfigString(R"(
watch:
  enabled: true
  interval: 30
  source: /tmp/x.fw
)");
  ASSERT_TRUE(r);
  EXPECT_EQ(r->watch_interval, std::chrono::seconds(30));
}

TEST(ConfigTest, IntervalMinutesAndHours) {
  auto r = ParseConfigString(R"(
watch:
  enabled: true
  interval: 2m
  source: /tmp/x.fw
)");
  ASSERT_TRUE(r);
  EXPECT_EQ(r->watch_interval, std::chrono::seconds(120));

  r = ParseConfigString(R"(
watch:
  enabled: true
  interval: 1h
  source: /tmp/x.fw
)");
  ASSERT_TRUE(r);
  EXPECT_EQ(r->watch_interval, std::chrono::seconds(3600));
}

TEST(ConfigTest, IntervalBadValueFails) {
  auto r = ParseConfigString(R"(
watch:
  enabled: true
  interval: never
  source: /tmp/x.fw
)");
  EXPECT_FALSE(r);
  EXPECT_EQ(r.error().code, ConfigError::kInvalidValue);
}

TEST(ConfigTest, WatchEnabledRequiresSource) {
  auto r = ParseConfigString(R"(
watch:
  enabled: true
)");
  EXPECT_FALSE(r);
  EXPECT_EQ(r.error().code, ConfigError::kInvalidValue);
}

TEST(ConfigTest, WatchDisabledIgnoresEmptySource) {
  auto r = ParseConfigString(R"(
watch:
  enabled: false
)");
  ASSERT_TRUE(r);
  EXPECT_FALSE(r->watch_enabled);
}

TEST(ConfigTest, MalformedYamlFails) {
  auto r = ParseConfigString("interfaces: [eth0,");
  EXPECT_FALSE(r);
  EXPECT_EQ(r.error().code, ConfigError::kParseFailed);
}

TEST(ConfigTest, ParseFileMissingReportsNotFound) {
  auto r = ParseConfigFile("/nonexistent/never.yaml");
  EXPECT_FALSE(r);
  EXPECT_EQ(r.error().code, ConfigError::kFileNotFound);
}

TEST(ConfigTest, FullExample) {
  auto r = ParseConfigString(R"(
interfaces:
  - eth0
socket: ipc:///run/f/fd.sock
pin_path: /sys/fs/bpf/f
log_level: info
watch:
  enabled: true
  interval: 5s
  source: /etc/f/rules.fw
  compiled_dir: /usr/share/f/compiled
)");
  ASSERT_TRUE(r);
  EXPECT_EQ(r->interfaces.size(), 1u);
  EXPECT_EQ(r->socket_addr, "ipc:///run/f/fd.sock");
  EXPECT_TRUE(r->watch_enabled);
  EXPECT_EQ(r->watch_source, "/etc/f/rules.fw");
}

// -- the runtime log level -------------------------------------------
//
// Persistence is the point rather than a convenience: the reason to
// raise the level is usually that something killed the box, and a
// level that reverted on reboot would be off again exactly when the
// next occurrence happened.

TEST(LogLevelTest, KnownNamesApply) {
  for (const auto* name :
       {"trace", "debug", "info", "warn", "error"}) {
    EXPECT_TRUE(ApplyLogLevel(name)) << name;
  }
}

TEST(LogLevelTest, AnUnknownNameChangesNothing) {
  EXPECT_FALSE(ApplyLogLevel("verbose"));
  EXPECT_FALSE(ApplyLogLevel(""));
}

TEST(LogLevelTest, PersistingRewritesTheLineInPlace) {
  auto path = std::filesystem::temp_directory_path() /
              "f-loglevel-test.yaml";
  std::ofstream(path) << "# a note the operator left\n"
                      << "socket_addr: ipc:///run/f/control.sock\n"
                      << "log_level: info\n";
  ASSERT_FALSE(PersistLogLevel(path.string(), "debug").has_value());
  std::ifstream in(path);
  std::string body((std::istreambuf_iterator<char>(in)), {});
  EXPECT_NE(body.find("log_level: debug"), std::string::npos) << body;
  EXPECT_EQ(body.find("log_level: info"), std::string::npos) << body;
  // The rest of the file survives. A config that loses its comments
  // every time a level changes is one nobody annotates twice.
  EXPECT_NE(body.find("# a note the operator left"),
            std::string::npos) << body;
  EXPECT_NE(body.find("socket_addr:"), std::string::npos) << body;
  std::filesystem::remove(path);
}

TEST(LogLevelTest, PersistingAddsTheLineWhenAbsent) {
  auto path = std::filesystem::temp_directory_path() /
              "f-loglevel-add.yaml";
  std::ofstream(path) << "socket_addr: ipc:///run/f/control.sock\n";
  ASSERT_FALSE(PersistLogLevel(path.string(), "trace").has_value());
  std::ifstream in(path);
  std::string body((std::istreambuf_iterator<char>(in)), {});
  EXPECT_NE(body.find("log_level: trace"), std::string::npos) << body;
  std::filesystem::remove(path);
}

TEST(LogLevelTest, PersistedLevelIsWhatTheNextBootReads) {
  // The whole claim in one test: what was written is what LoadConfig
  // returns, so a level survives the restart it was raised for.
  auto path = std::filesystem::temp_directory_path() /
              "f-loglevel-roundtrip.yaml";
  std::ofstream(path) << "log_level: info\n";
  ASSERT_FALSE(PersistLogLevel(path.string(), "debug").has_value());
  auto cfg = ParseConfigFile(path.string());
  ASSERT_TRUE(cfg.has_value());
  EXPECT_EQ(cfg->log_level, "debug");
  std::filesystem::remove(path);
}

TEST(LogLevelTest, AnUnwritablePathIsReportedNotSwallowed) {
  auto err = PersistLogLevel("/proc/f-nope/fd.yaml", "debug");
  EXPECT_TRUE(err.has_value());
}

TEST(AutoreloadTest, TheKeyIsRewrittenInsideItsBlock) {
  auto path = std::filesystem::temp_directory_path() /
              "f-watch-rewrite.yaml";
  std::ofstream(path) << "# top note\n"
                      << "log_level: info\n"
                      << "watch:\n"
                      << "  # why this box hot-reloads\n"
                      << "  enabled: true\n"
                      << "  interval: 5s\n"
                      << "  source: /etc/f/rules.fw\n";
  ASSERT_FALSE(
      PersistBlockKey(path.string(), "watch", "enabled", "false").has_value());
  std::ifstream in(path);
  std::string body((std::istreambuf_iterator<char>(in)), {});
  EXPECT_NE(body.find("  enabled: false"), std::string::npos) << body;
  EXPECT_EQ(body.find("enabled: true"), std::string::npos) << body;
  // Indentation and comments both survive; a two-space key that came
  // back at column 0 would move out of the block it belongs to.
  EXPECT_NE(body.find("# why this box hot-reloads"),
            std::string::npos) << body;
  EXPECT_NE(body.find("  source: /etc/f/rules.fw"),
            std::string::npos) << body;
  std::filesystem::remove(path);
}

TEST(AutoreloadTest, ASimilarKeyInAnotherBlockIsLeftAlone) {
  // The reason this is line-wise-within-a-block and not a bare
  // search: `enabled` is not a rare word in a config file, and
  // rewriting the wrong one turns something else on silently.
  auto path = std::filesystem::temp_directory_path() /
              "f-watch-scope.yaml";
  std::ofstream(path) << "dhcp:\n"
                      << "  enabled: true\n"
                      << "watch:\n"
                      << "  enabled: true\n";
  ASSERT_FALSE(
      PersistBlockKey(path.string(), "watch", "enabled", "false").has_value());
  std::ifstream in(path);
  std::string body((std::istreambuf_iterator<char>(in)), {});
  EXPECT_NE(body.find("dhcp:\n  enabled: true\n"), std::string::npos)
      << body;
  EXPECT_NE(body.find("watch:\n  enabled: false\n"),
            std::string::npos) << body;
  std::filesystem::remove(path);
}

TEST(AutoreloadTest, AMissingKeyIsAddedInsideTheBlock) {
  auto path = std::filesystem::temp_directory_path() /
              "f-watch-add.yaml";
  std::ofstream(path) << "watch:\n"
                      << "  source: /etc/f/rules.fw\n"
                      << "log_level: info\n";
  ASSERT_FALSE(
      PersistBlockKey(path.string(), "watch", "enabled", "true").has_value());
  auto cfg = ParseConfigFile(path.string());
  ASSERT_TRUE(cfg.has_value()) << cfg.error().message;
  EXPECT_TRUE(cfg->watch_enabled);
  EXPECT_EQ(cfg->watch_source, "/etc/f/rules.fw");
  std::filesystem::remove(path);
}

TEST(AutoreloadTest, AMissingBlockIsCreated) {
  auto path = std::filesystem::temp_directory_path() /
              "f-watch-noblock.yaml";
  std::ofstream(path) << "log_level: info\n";
  ASSERT_FALSE(
      PersistBlockKey(path.string(), "watch", "interval", "30s").has_value());
  auto cfg = ParseConfigFile(path.string());
  ASSERT_TRUE(cfg.has_value()) << cfg.error().message;
  EXPECT_EQ(cfg->watch_interval, std::chrono::seconds{30});
  std::filesystem::remove(path);
}

TEST(AutoreloadTest, PersistedStateIsWhatTheNextBootReads) {
  // The whole claim: turning autoreload off at the CLI is still off
  // after a restart. Anything less and the operator who disabled it
  // finds it running again after the next reboot.
  auto path = std::filesystem::temp_directory_path() /
              "f-watch-roundtrip.yaml";
  std::ofstream(path) << "watch:\n"
                      << "  enabled: true\n"
                      << "  interval: 5s\n"
                      << "  source: /etc/f/rules.fw\n";
  ASSERT_FALSE(
      PersistBlockKey(path.string(), "watch", "enabled", "false").has_value());
  ASSERT_FALSE(
      PersistBlockKey(path.string(), "watch", "interval", "17s").has_value());
  auto cfg = ParseConfigFile(path.string());
  ASSERT_TRUE(cfg.has_value()) << cfg.error().message;
  EXPECT_FALSE(cfg->watch_enabled);
  EXPECT_EQ(cfg->watch_interval, std::chrono::seconds{17});
  std::filesystem::remove(path);
}

TEST(AutoreloadTest, AnUnwritablePathIsReportedNotSwallowed) {
  auto err = PersistBlockKey("/proc/f-nope/fd.yaml", "watch",
                             "enabled", "true");
  EXPECT_TRUE(err.has_value());
}

// NOTE, and it limits what everything below proves: `fd` does not
// use this parser. cmd/fd.cc hand-rolls its own read of the same
// fd.yaml, and f::ParseConfigFile has no caller outside these tests.
// So these cover the library parser and the persister — the write
// half is the one `fd` really consumes — while fd's own reader is
// covered by nothing. The two also disagree: this parser refuses a
// zero duration, fd's floors it to 1s. Recorded in
// f.planning/CLI_COVERAGE_AUDIT.md rather than unified here, because
// fd's forgiving behaviour is the right one for a firewall and
// swapping in the strict parser would let a typo in fd.yaml stop the
// box from filtering.
TEST(ConntrackConfigTest, TimeoutAndSweepRoundTrip) {
  auto path = std::filesystem::temp_directory_path() /
              "f-conntrack-roundtrip.yaml";
  std::ofstream(path) << "log_level: info\n";
  ASSERT_FALSE(PersistBlockKey(path.string(), "conntrack", "timeout",
                               "120s").has_value());
  ASSERT_FALSE(PersistBlockKey(path.string(), "conntrack",
                               "gc_interval", "10s").has_value());
  auto cfg = ParseConfigFile(path.string());
  ASSERT_TRUE(cfg.has_value()) << cfg.error().message;
  EXPECT_EQ(cfg->conntrack_timeout_s, 120u);
  EXPECT_EQ(cfg->conntrack_gc_interval_s, 10u);
  std::filesystem::remove(path);
}

TEST(ConntrackConfigTest, DefaultsAreTheDocumentedOnes) {
  auto cfg = ParseConfigString("log_level: info\n");
  ASSERT_TRUE(cfg.has_value());
  EXPECT_EQ(cfg->conntrack_timeout_s, 300u);
  EXPECT_EQ(cfg->conntrack_gc_interval_s, 30u);
}

TEST(ConntrackConfigTest, ZeroIsRefusedRatherThanAccepted) {
  // A zero timeout expires every flow the instant it is created and
  // a zero sweep never reclaims anything. Both would read as a
  // firewall that started dropping replies for no visible reason.
  auto t = ParseConfigString("conntrack:\n  timeout: 0s\n");
  EXPECT_FALSE(t.has_value());
  auto g = ParseConfigString("conntrack:\n  gc_interval: 0s\n");
  EXPECT_FALSE(g.has_value());
}

TEST(ConntrackConfigTest, ABadDurationIsNamedNotIgnored) {
  auto cfg = ParseConfigString("conntrack:\n  timeout: soon\n");
  ASSERT_FALSE(cfg.has_value());
  EXPECT_NE(cfg.error().message.find("conntrack.timeout"),
            std::string::npos) << cfg.error().message;
}

TEST(ConntrackConfigTest, TheWatchBlockIsUntouchedByAConntrackWrite) {
  auto path = std::filesystem::temp_directory_path() /
              "f-conntrack-scope.yaml";
  std::ofstream(path) << "watch:\n"
                      << "  interval: 5s\n"
                      << "conntrack:\n"
                      << "  interval: 9s\n";
  ASSERT_FALSE(PersistBlockKey(path.string(), "conntrack", "interval",
                               "11s").has_value());
  std::ifstream in(path);
  std::string body((std::istreambuf_iterator<char>(in)), {});
  EXPECT_NE(body.find("watch:\n  interval: 5s\n"), std::string::npos)
      << body;
  EXPECT_NE(body.find("conntrack:\n  interval: 11s\n"),
            std::string::npos) << body;
  std::filesystem::remove(path);
}

}  // namespace
}  // namespace f
