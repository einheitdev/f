/// @file test_sysconfig_rsyslog.cc
/// @brief Getting the log off the box.
///
/// `show log` reads the local journal, and a firewall whose log lives
/// only on the firewall fails the first question any audit asks. It
/// fails it hardest in the case the persistent log level was built
/// for — something killed the appliance and we want to know what —
/// because if the box is gone, so is the evidence.

#include <gtest/gtest.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <string>

#include "f/sysconfig/edit.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/rsyslog.h"
#include "f/sysconfig/validate.h"

namespace f::sysconfig {
namespace {

namespace fs = std::filesystem;

constexpr const char* kBase = R"(hostname: box
zones:
  wan: {}
interfaces:
  wan0:
    mac: 00:11:22:33:44:01
    address: 192.168.1.10/24
    zone: wan
)";

auto ParseOk(const std::string& text) -> SystemConfig {
  auto r = ParseSystemConfigString(text);
  EXPECT_TRUE(r.has_value());
  return r ? *r : SystemConfig{};
}

auto Codes(const SystemConfig& cfg) -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& d : Validate(cfg).diagnostics) out.push_back(d.code);
  return out;
}

auto Has(const std::vector<std::string>& v, const std::string& c)
    -> bool {
  return std::find(v.begin(), v.end(), c) != v.end();
}

auto WithTargets(const std::string& body) -> std::string {
  return std::string(kBase) + "logging:\n  remote:\n" + body;
}

// -- plan -----------------------------------------------------------

TEST(RsyslogPlanTest, NoCollectorMeansNoArtifact) {
  auto plan = PlanRsyslog(ParseOk(kBase));
  EXPECT_FALSE(plan.needed);
  EXPECT_TRUE(plan.content.empty());
}

TEST(RsyslogPlanTest, OneAtIsUdpAndTwoIsTcp) {
  // The single most error-prone character in an rsyslog config,
  // which is exactly why it is generated rather than typed.
  auto plan = PlanRsyslog(ParseOk(WithTargets(
      "    - host: 10.0.0.5\n      protocol: udp\n"
      "    - host: 10.0.0.6\n      port: 6514\n"
      "      protocol: tcp\n")));
  ASSERT_TRUE(plan.needed);
  EXPECT_NE(plan.content.find("*.* @10.0.0.5:514\n"),
            std::string::npos) << plan.content;
  EXPECT_NE(plan.content.find("*.* @@10.0.0.6:6514\n"),
            std::string::npos) << plan.content;
}

TEST(RsyslogPlanTest, EverythingIsForwardedNotJustOurOwnLines) {
  // An appliance that shipped only its firewall messages would
  // leave the kernel oops and the OOM kill that explain the outage
  // on the box that had it.
  auto plan = PlanRsyslog(ParseOk(WithTargets(
      "    - host: 10.0.0.5\n")));
  EXPECT_NE(plan.content.find("*.* "), std::string::npos)
      << plan.content;
}

TEST(RsyslogPlanTest, TheQueueKeepsAMissingCollectorFromBlocking) {
  // Without these, a collector that stops answering blocks rsyslog,
  // and a firewall that stalls because its log server is down has
  // turned an audit convenience into an outage.
  auto plan = PlanRsyslog(ParseOk(WithTargets(
      "    - host: 10.0.0.5\n")));
  EXPECT_NE(plan.content.find("$ActionQueueType LinkedList"),
            std::string::npos) << plan.content;
  EXPECT_NE(plan.content.find("$ActionResumeRetryCount -1"),
            std::string::npos) << plan.content;
}

TEST(RsyslogPlanTest, TargetsAreReportedForTheOperator) {
  auto plan = PlanRsyslog(ParseOk(WithTargets(
      "    - host: 10.0.0.5\n      port: 1514\n"
      "      protocol: tcp\n")));
  ASSERT_EQ(plan.targets.size(), 1u);
  EXPECT_EQ(plan.targets[0], "10.0.0.5:1514/tcp");
}

// -- validate -------------------------------------------------------

TEST(RsyslogValidateTest, ABadProtocolIsRefused) {
  auto cfg = ParseOk(WithTargets(
      "    - host: 10.0.0.5\n      protocol: sctp\n"));
  EXPECT_TRUE(Has(Codes(cfg), "SC070"));
}

TEST(RsyslogValidateTest, APortOutOfRangeIsRefused) {
  auto cfg = ParseOk(WithTargets(
      "    - host: 10.0.0.5\n      port: 70000\n"));
  EXPECT_TRUE(Has(Codes(cfg), "SC070"));
}

TEST(RsyslogValidateTest, AMissingHostIsRefused) {
  auto cfg = ParseOk(WithTargets("    - port: 514\n"));
  EXPECT_TRUE(Has(Codes(cfg), "SC070"));
}

TEST(RsyslogValidateTest, TheSameCollectorTwiceIsRefused) {
  // Every line would be sent twice, and the duplicate is invisible
  // from this end.
  auto cfg = ParseOk(WithTargets(
      "    - host: 10.0.0.5\n    - host: 10.0.0.5\n"));
  EXPECT_TRUE(Has(Codes(cfg), "SC071"));
}

TEST(RsyslogValidateTest, UdpIsWarnedAboutButAllowed) {
  // A warning, not a refusal: UDP loses lines silently, which is the
  // wrong default for an evidence trail — but it is what every
  // collector accepts.
  auto cfg = ParseOk(WithTargets("    - host: 10.0.0.5\n"));
  auto result = Validate(cfg);
  EXPECT_FALSE(result.HasErrors());
  auto it = std::find_if(
      result.diagnostics.begin(), result.diagnostics.end(),
      [](const Diagnostic& d) { return d.code == "SC072"; });
  ASSERT_NE(it, result.diagnostics.end());
  EXPECT_EQ(it->severity, Severity::kWarning);
}

TEST(RsyslogValidateTest, TcpIsNotWarnedAbout) {
  auto cfg = ParseOk(WithTargets(
      "    - host: 10.0.0.5\n      protocol: tcp\n"));
  EXPECT_FALSE(Has(Codes(cfg), "SC072"));
}

// -- edit -----------------------------------------------------------

TEST(RsyslogEditTest, TheBlockIsCreatedFromNothing) {
  auto r = SetLogRemote(kBase, "10.0.0.5", 514, "udp");
  ASSERT_TRUE(r.has_value()) << r.error();
  auto cfg = ParseOk(*r);
  ASSERT_EQ(cfg.log_targets.size(), 1u);
  EXPECT_EQ(cfg.log_targets[0].host, "10.0.0.5");
  EXPECT_EQ(cfg.log_targets[0].port, 514);
}

TEST(RsyslogEditTest, RestatingACollectorChangesItRatherThanDoubling) {
  // A second copy would silently send every line twice.
  auto a = SetLogRemote(kBase, "10.0.0.5", 514, "udp");
  ASSERT_TRUE(a.has_value());
  auto b = SetLogRemote(*a, "10.0.0.5", 6514, "tcp");
  ASSERT_TRUE(b.has_value()) << b.error();
  auto cfg = ParseOk(*b);
  ASSERT_EQ(cfg.log_targets.size(), 1u);
  EXPECT_EQ(cfg.log_targets[0].port, 6514);
  EXPECT_EQ(cfg.log_targets[0].protocol, "tcp");
}

TEST(RsyslogEditTest, TwoCollectorsBothSurvive) {
  auto a = SetLogRemote(kBase, "10.0.0.5", 514, "udp");
  ASSERT_TRUE(a.has_value());
  auto b = SetLogRemote(*a, "10.0.0.6", 514, "tcp");
  ASSERT_TRUE(b.has_value());
  EXPECT_EQ(ParseOk(*b).log_targets.size(), 2u);
}

TEST(RsyslogEditTest, TheScaffoldingGoesWithTheLastCollector) {
  auto a = SetLogRemote(kBase, "10.0.0.5", 514, "udp");
  ASSERT_TRUE(a.has_value());
  auto gone = ClearLogRemote(*a, "10.0.0.5");
  ASSERT_TRUE(gone.has_value()) << gone.error();
  // `logging:` with nothing under it says the box forwards
  // somewhere, and it does not.
  EXPECT_EQ(gone->find("logging:"), std::string::npos) << *gone;
  EXPECT_TRUE(ParseOk(*gone).log_targets.empty());
}

TEST(RsyslogEditTest, RemovingOneOfTwoLeavesTheOther) {
  auto a = SetLogRemote(kBase, "10.0.0.5", 514, "udp");
  ASSERT_TRUE(a.has_value());
  auto b = SetLogRemote(*a, "10.0.0.6", 514, "tcp");
  ASSERT_TRUE(b.has_value());
  auto c = ClearLogRemote(*b, "10.0.0.5");
  ASSERT_TRUE(c.has_value()) << c.error();
  auto cfg = ParseOk(*c);
  ASSERT_EQ(cfg.log_targets.size(), 1u);
  EXPECT_EQ(cfg.log_targets[0].host, "10.0.0.6");
}

TEST(RsyslogEditTest, RemovingAnAbsentCollectorSaysSo) {
  EXPECT_FALSE(ClearLogRemote(kBase, "10.0.0.5").has_value());
}

TEST(RsyslogEditTest, BadArgumentsAreRefusedAtTheEdit) {
  EXPECT_FALSE(SetLogRemote(kBase, "", 514, "udp").has_value());
  EXPECT_FALSE(SetLogRemote(kBase, "h", 0, "udp").has_value());
  EXPECT_FALSE(SetLogRemote(kBase, "h", 514, "sctp").has_value());
}

// -- apply ----------------------------------------------------------

TEST(RsyslogApplyTest, RemovingTheLastCollectorRemovesTheArtifact) {
  // The reason apply is unconditional rather than gated on a
  // `needed` flag: a config still forwarding to a decommissioned
  // collector is worse than one forwarding nowhere.
  auto dir = fs::temp_directory_path() / "f-rsyslog-apply-test";
  fs::create_directories(dir);
  const auto path = (dir / "10-f-remote.conf").string();

  RsyslogOptions opts;
  opts.conf_path = path;

  auto with = SetLogRemote(kBase, "10.0.0.5", 514, "tcp");
  ASSERT_TRUE(with.has_value());
  ASSERT_TRUE(ApplyRsyslog(ParseOk(*with), opts).has_value());
  EXPECT_TRUE(fs::exists(path));

  ASSERT_TRUE(ApplyRsyslog(ParseOk(kBase), opts).has_value());
  EXPECT_FALSE(fs::exists(path)) << "artifact outlived its config";
  fs::remove_all(dir);
}

TEST(RsyslogApplyTest, AHandWrittenFileIsNotRemoved) {
  auto dir = fs::temp_directory_path() / "f-rsyslog-hand-test";
  fs::create_directories(dir);
  const auto path = (dir / "10-f-remote.conf").string();
  std::ofstream(path) << "*.* @@somewhere.else:514\n";

  RsyslogOptions opts;
  opts.conf_path = path;
  auto r = ApplyRsyslog(ParseOk(kBase), opts);
  EXPECT_FALSE(r.has_value());
  EXPECT_TRUE(fs::exists(path));
  fs::remove_all(dir);
}

}  // namespace
}  // namespace f::sysconfig
