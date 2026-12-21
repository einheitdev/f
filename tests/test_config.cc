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
  // fd's real default, and the only copy of it. It used to say
  // /tmp/fd-control.sock here while fd used this one.
  EXPECT_EQ(r->socket_addr, "ipc:///run/f/control.sock");
  EXPECT_EQ(r->pin_path, "/sys/fs/bpf/f");
  EXPECT_EQ(r->log_level, "info");
  EXPECT_FALSE(r->watch_enabled);
  EXPECT_EQ(r->watch_interval, std::chrono::seconds(5));
  EXPECT_TRUE(r->interfaces.empty());
}

// The trap that unifying the parsers set, and the reason
// DaemonConfig holds the only copy of each default.
//
// `fd` applies cfg.socket_addr whenever a config file loaded, not
// only when the file named `socket:`. So a file that merely omits
// the key still supplies a value -- and if that value were a
// second, staler default, every deployment with a minimal fd.yaml
// would silently move its control socket and the CLI would stop
// finding the daemon.
TEST(ConfigTest, OmittedKeysYieldTheSameDefaultsFdStartsFrom) {
  auto r = ParseConfigString("log_level: debug\n");
  ASSERT_TRUE(r);
  const DaemonConfig defaults;
  EXPECT_EQ(r->socket_addr, defaults.socket_addr);
  EXPECT_EQ(r->pin_path, defaults.pin_path);
  EXPECT_EQ(r->conntrack_timeout_s, defaults.conntrack_timeout_s);
  EXPECT_EQ(r->bundle_max_attempts, defaults.bundle_max_attempts);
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

// These two used to expect a refusal, and the refusal never ran:
// `fd` had its own forgiving parser and this one had no caller. Now
// that `fd` uses this parser, refusing is the wrong contract -- a
// typo in fd.yaml would stop the box filtering. The contract is
// keep the default AND name what was rejected, so the operator does
// not go on believing a value is in force.

TEST(ConfigTest, ABadIntervalKeepsTheDefaultAndIsNamed) {
  auto r = ParseConfigString(R"(
watch:
  enabled: true
  interval: never
  source: /tmp/x.fw
)");
  ASSERT_TRUE(r);
  EXPECT_EQ(r->watch_interval, std::chrono::seconds(5));
  EXPECT_TRUE(r->watch_enabled);
  ASSERT_EQ(r->problems.size(), 1u);
  EXPECT_NE(r->problems[0].find("watch.interval"), std::string::npos)
      << r->problems[0];
  EXPECT_NE(r->problems[0].find("never"), std::string::npos)
      << r->problems[0];
}

TEST(ConfigTest, WatchEnabledWithNoSourceTurnsAutoreloadOff) {
  // Not a refusal and not a watcher polling the empty string, which
  // would have reported itself on while reloading nothing.
  auto r = ParseConfigString(R"(
watch:
  enabled: true
)");
  ASSERT_TRUE(r);
  EXPECT_FALSE(r->watch_enabled);
  ASSERT_EQ(r->problems.size(), 1u);
  EXPECT_NE(r->problems[0].find("watch.source"), std::string::npos)
      << r->problems[0];
}

TEST(ConfigTest, ACleanFileHasNoProblems) {
  auto r = ParseConfigString(R"(
socket: tcp://0.0.0.0:9000
log_level: debug
conntrack:
  timeout: 120s
watch:
  enabled: true
  interval: 10s
  source: /etc/f/rules.fw
)");
  ASSERT_TRUE(r);
  EXPECT_TRUE(r->problems.empty()) << r->problems.size();
}

TEST(ConfigTest, TheRetiredInterfacesKeyIsNamed) {
  // A box whose fd.yaml still lists ports is a box whose operator
  // believes he chose them. He did not; the bundle's zones do.
  auto r = ParseConfigString("interfaces:\n  - eth0\n");
  ASSERT_TRUE(r);
  ASSERT_EQ(r->problems.size(), 1u);
  EXPECT_NE(r->problems[0].find("no longer read"), std::string::npos)
      << r->problems[0];
}

TEST(ConfigTest, ABadLogLevelKeepsTheOldOne) {
  // Checked at parse rather than at apply: fd sets the level before
  // it opens anything else, so a level it silently ignored would
  // take the one message explaining why along with it.
  auto r = ParseConfigString("log_level: verbose\n");
  ASSERT_TRUE(r);
  EXPECT_EQ(r->log_level, "info");
  ASSERT_EQ(r->problems.size(), 1u);
  EXPECT_NE(r->problems[0].find("verbose"), std::string::npos)
      << r->problems[0];
}

TEST(ConfigTest, TheBundleBlockIsParsedHereNow) {
  // It used to be read only by fd's private parser, which is why
  // nothing tested it.
  auto r = ParseConfigString(R"(
bundle:
  on_load_failure: fail-closed
  max_load_attempts: 5
)");
  ASSERT_TRUE(r);
  EXPECT_EQ(r->bundle_max_attempts, 5);
  EXPECT_EQ(r->bundle_policy, GuardPolicy::kFailClosed);
  EXPECT_TRUE(r->problems.empty());
}

TEST(ConfigTest, ATypoInTheAntiLockoutPolicyKeepsTheSafeDefault) {
  // Refusing to start over a typo in an anti-lockout setting would
  // be its own lockout.
  auto r = ParseConfigString("bundle:\n  on_load_failure: fale\n");
  ASSERT_TRUE(r);
  EXPECT_EQ(r->bundle_policy, GuardPolicy::kFallback);
  ASSERT_EQ(r->problems.size(), 1u);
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

// As of 2026-08-27 `fd` uses this parser. It previously hand-rolled
// its own read of the same fd.yaml, so every assertion in this file
// described a parser nothing ran.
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
  // What `set conntrack <kind>` writes is read back as that kind.
  ASSERT_FALSE(PersistBlockKey(path.string(), "conntrack",
                               "tcp_established", "7200s").has_value());
  cfg = ParseConfigFile(path.string());
  ASSERT_TRUE(cfg.has_value()) << cfg.error().message;
  EXPECT_EQ(cfg->conntrack_timeouts.tcp_established, 7200u);
  EXPECT_EQ(cfg->conntrack_timeouts.udp, 120u);
  std::filesystem::remove(path);
}

TEST(OnStopConfigTest, DetachIsTheDefaultAndKeepIsRead) {
  auto none = ParseConfigString("log_level: info\n");
  ASSERT_TRUE(none.has_value());
  EXPECT_FALSE(none->on_stop_keep);
  auto keep = ParseConfigString("on_stop: keep\n");
  ASSERT_TRUE(keep.has_value());
  EXPECT_TRUE(keep->on_stop_keep);
  EXPECT_TRUE(keep->problems.empty());
  auto detach = ParseConfigString("on_stop: detach\n");
  ASSERT_TRUE(detach.has_value());
  EXPECT_FALSE(detach->on_stop_keep);
}

TEST(OnStopConfigTest, AnUnknownValueIsNamedAndDetaches) {
  // The safe reading of a typo is the appliance's stop.
  auto cfg = ParseConfigString("on_stop: linger\n");
  ASSERT_TRUE(cfg.has_value());
  EXPECT_FALSE(cfg->on_stop_keep);
  ASSERT_EQ(cfg->problems.size(), 1u);
  EXPECT_NE(cfg->problems[0].find("linger"), std::string::npos);
}

TEST(SocketsConfigTest, TheNodesRootByDefaultAndAnAbsolutePathRead) {
  auto none = ParseConfigString("log_level: info\n");
  ASSERT_TRUE(none.has_value());
  EXPECT_EQ(none->sockets_cgroup, "/sys/fs/cgroup");
  auto set = ParseConfigString("sockets:\n  cgroup: /run/f/cgroup\n");
  ASSERT_TRUE(set.has_value());
  EXPECT_EQ(set->sockets_cgroup, "/run/f/cgroup");
  EXPECT_TRUE(set->problems.empty());
}

TEST(SocketsConfigTest, ARelativePathIsNamedAndTheDefaultKept) {
  auto cfg = ParseConfigString("sockets:\n  cgroup: kubepods\n");
  ASSERT_TRUE(cfg.has_value());
  EXPECT_EQ(cfg->sockets_cgroup, "/sys/fs/cgroup");
  ASSERT_EQ(cfg->problems.size(), 1u);
  EXPECT_NE(cfg->problems[0].find("kubepods"), std::string::npos);
}

TEST(ConntrackConfigTest, EachKindHasItsOwnKey) {
  auto cfg = ParseConfigString(
      "conntrack:\n  tcp_established: 2h\n  tcp_opening: 20s\n"
      "  udp: 15s\n  udp_stream: 120s\n  icmp: 5s\n  other: 60s\n"
      "  tcp_closing: 90s\n  tcp_closed: 4s\n");
  ASSERT_TRUE(cfg.has_value());
  EXPECT_TRUE(cfg->problems.empty());
  const auto& t = cfg->conntrack_timeouts;
  EXPECT_EQ(t.tcp_established, 7200u);
  EXPECT_EQ(t.tcp_opening, 20u);
  EXPECT_EQ(t.tcp_closing, 90u);
  EXPECT_EQ(t.tcp_closed, 4u);
  EXPECT_EQ(t.udp, 15u);
  EXPECT_EQ(t.udp_stream, 120u);
  EXPECT_EQ(t.icmp, 5u);
  EXPECT_EQ(t.other, 60u);
}

TEST(ConntrackConfigTest, TheShippedOldTimeoutSaysNothing) {
  // Every fd.yaml before 0.17 carries `timeout: 300s`. Read as "every
  // kind", an upgraded box would keep ending idle sessions at 300 s.
  auto cfg = ParseConfigString("conntrack:\n  timeout: 300s\n");
  ASSERT_TRUE(cfg.has_value());
  EXPECT_EQ(cfg->conntrack_timeouts.tcp_established, 86400u);
  EXPECT_EQ(cfg->conntrack_timeouts.udp, 60u);
  EXPECT_TRUE(cfg->problems.empty());
}

TEST(ConntrackConfigTest, AnOldTimeoutSomebodyChoseStillMeansEveryKind) {
  auto cfg = ParseConfigString("conntrack:\n  timeout: 3600s\n");
  ASSERT_TRUE(cfg.has_value());
  const auto& t = cfg->conntrack_timeouts;
  EXPECT_EQ(t.tcp_established, 3600u);
  EXPECT_EQ(t.tcp_opening, 3600u);
  EXPECT_EQ(t.udp, 3600u);
  EXPECT_EQ(t.other, 3600u);
  // It never meant a closed connection.
  EXPECT_EQ(t.tcp_closed, 10u);
  // A kind's own key wins, wherever it stands in the file.
  auto both = ParseConfigString(
      "conntrack:\n  udp: 20s\n  timeout: 3600s\n");
  ASSERT_TRUE(both.has_value());
  EXPECT_EQ(both->conntrack_timeouts.udp, 20u);
  EXPECT_EQ(both->conntrack_timeouts.icmp, 3600u);
}

TEST(ConntrackConfigTest, AKindOutOfRangeKeepsItsDefaultAndIsNamed) {
  auto cfg = ParseConfigString(
      "conntrack:\n  tcp_established: 0s\n  udp: 40d\n");
  ASSERT_TRUE(cfg.has_value());
  EXPECT_EQ(cfg->conntrack_timeouts.tcp_established, 86400u);
  EXPECT_EQ(cfg->conntrack_timeouts.udp, 60u);
  ASSERT_EQ(cfg->problems.size(), 2u);
  EXPECT_NE(cfg->problems[0].find("conntrack.tcp_established"),
            std::string::npos);
}

TEST(ConntrackConfigTest, DefaultsAreTheDocumentedOnes) {
  auto cfg = ParseConfigString("log_level: info\n");
  ASSERT_TRUE(cfg.has_value());
  EXPECT_EQ(cfg->conntrack_timeout_s, 300u);
  EXPECT_EQ(cfg->conntrack_gc_interval_s, 30u);
}

TEST(ConntrackConfigTest, ZeroKeepsTheDefaultRatherThanApplying) {
  // A zero timeout expires every flow the instant it is created and
  // a zero sweep never reclaims anything -- and YAML spells both of
  // those exactly the way it spells leaving the key out. Neither is
  // reachable; the default stands and the attempt is named.
  auto t = ParseConfigString("conntrack:\n  timeout: 0s\n");
  ASSERT_TRUE(t);
  EXPECT_EQ(t->conntrack_timeout_s, 300u);
  EXPECT_EQ(t->problems.size(), 1u);
  auto g = ParseConfigString("conntrack:\n  gc_interval: 0s\n");
  ASSERT_TRUE(g);
  EXPECT_EQ(g->conntrack_gc_interval_s, 30u);
  EXPECT_EQ(g->problems.size(), 1u);
}

TEST(ConntrackConfigTest, ABadDurationIsNamedNotIgnored) {
  auto cfg = ParseConfigString("conntrack:\n  timeout: soon\n");
  ASSERT_TRUE(cfg);
  EXPECT_EQ(cfg->conntrack_timeout_s, 300u);
  ASSERT_EQ(cfg->problems.size(), 1u);
  EXPECT_NE(cfg->problems[0].find("conntrack.timeout"),
            std::string::npos) << cfg->problems[0];
  EXPECT_NE(cfg->problems[0].find("soon"), std::string::npos)
      << cfg->problems[0];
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

TEST(ConfigTest, L7IsOffUnlessSaid) {
  auto none = ParseConfigString("");
  ASSERT_TRUE(none);
  EXPECT_FALSE(none->l7_enabled);
  EXPECT_EQ(none->l7_mark, 0x10000000u);
  EXPECT_EQ(none->l7_socket, "/run/f/l7.sock");
  EXPECT_EQ(none->l7_group, "f-l7");
  EXPECT_TRUE(none->l7_link);
  auto on = ParseConfigString(
      "l7:\n  enabled: true\n  mark: 0x20000\n  socket: /run/x/l7.sock\n"
      "  group: wheel\n  link: false\n");
  ASSERT_TRUE(on);
  EXPECT_TRUE(on->l7_enabled);
  EXPECT_EQ(on->l7_mark, 0x20000u);
  EXPECT_EQ(on->l7_socket, "/run/x/l7.sock");
  EXPECT_EQ(on->l7_group, "wheel");
  EXPECT_FALSE(on->l7_link);
  EXPECT_TRUE(on->problems.empty());
}

TEST(ConfigTest, L7LinkMarkIsItsOwnBit) {
  auto none = ParseConfigString("");
  ASSERT_TRUE(none);
  EXPECT_EQ(none->l7_link_mark, 0x20000000u);
  auto set = ParseConfigString("l7:\n  mark: 0x1000\n  link_mark: 0x2000\n");
  ASSERT_TRUE(set);
  EXPECT_EQ(set->l7_link_mark, 0x2000u);
  EXPECT_TRUE(set->l7_link);
  EXPECT_TRUE(set->problems.empty());
  // A bit the raw sockets carry too tells nothing: no packet socket.
  auto shared = ParseConfigString("l7:\n  mark: 0x3000\n  link_mark: 0x2000\n");
  ASSERT_TRUE(shared);
  EXPECT_FALSE(shared->l7_link);
  ASSERT_EQ(shared->problems.size(), 1u);
  EXPECT_NE(shared->problems[0].find("l7.link_mark"), std::string::npos);
  auto zero = ParseConfigString("l7:\n  link_mark: 0\n");
  ASSERT_TRUE(zero);
  EXPECT_EQ(zero->l7_link_mark, 0x20000000u);
  EXPECT_EQ(zero->problems.size(), 1u);
}

TEST(ConfigTest, L7LinkNotABooleanKeepsItOn) {
  auto bad = ParseConfigString("l7:\n  link: sometimes\n");
  ASSERT_TRUE(bad);
  EXPECT_TRUE(bad->l7_link);
  ASSERT_EQ(bad->problems.size(), 1u);
  EXPECT_NE(bad->problems[0].find("l7.link"), std::string::npos);
}

TEST(ConfigTest, L7BadValuesAreNamedAndDefaulted) {
  auto bad = ParseConfigString(
      "l7:\n  enabled: maybe\n  mark: 0\n  socket: relative.sock\n");
  ASSERT_TRUE(bad);
  EXPECT_FALSE(bad->l7_enabled);
  EXPECT_EQ(bad->l7_mark, 0x10000000u);
  EXPECT_EQ(bad->l7_socket, "/run/f/l7.sock");
  ASSERT_EQ(bad->problems.size(), 3u);
  EXPECT_NE(bad->problems[0].find("l7.enabled"), std::string::npos);
  EXPECT_NE(bad->problems[1].find("l7.mark"), std::string::npos);
  EXPECT_NE(bad->problems[2].find("l7.socket"), std::string::npos);
}

TEST(ConfigTest, XdpOnVethIsOffUnlessSaid) {
  auto none = ParseConfigString("");
  ASSERT_TRUE(none);
  EXPECT_FALSE(none->endpoints_xdp_on_veth);
  auto on = ParseConfigString("endpoints:\n  xdp_on_veth: true\n");
  ASSERT_TRUE(on);
  EXPECT_TRUE(on->endpoints_xdp_on_veth);
  auto bad = ParseConfigString("endpoints:\n  xdp_on_veth: maybe\n");
  ASSERT_TRUE(bad);
  EXPECT_FALSE(bad->endpoints_xdp_on_veth);
  ASSERT_EQ(bad->problems.size(), 1u);
  EXPECT_NE(bad->problems[0].find("xdp_on_veth"), std::string::npos);
}

}  // namespace
}  // namespace f
