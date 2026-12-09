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

TEST(RsyslogPlanTest, EachCollectorIsAnActionOfItsTransport) {
  // Generated rather than typed: one `@` too many was the commonest
  // mistake of the old forwarding syntax.
  auto plan = PlanRsyslog(ParseOk(WithTargets(
      "    - host: 10.0.0.5\n      protocol: udp\n"
      "    - host: 10.0.0.6\n      port: 6514\n"
      "      protocol: tcp\n")));
  ASSERT_TRUE(plan.needed);
  EXPECT_NE(plan.content.find("target=\"10.0.0.5\" port=\"514\"\n"
                              "       protocol=\"udp\""),
            std::string::npos) << plan.content;
  EXPECT_NE(plan.content.find("target=\"10.0.0.6\" port=\"6514\"\n"
                              "       protocol=\"tcp\""),
            std::string::npos) << plan.content;
}

TEST(RsyslogPlanTest, EverythingIsForwardedNotJustOurOwnLines) {
  // An appliance that shipped only its firewall messages would
  // leave the kernel oops and the OOM kill that explain the outage
  // on the box that had it: no stream named is every line.
  auto plan = PlanRsyslog(ParseOk(WithTargets(
      "    - host: 10.0.0.5\n")));
  EXPECT_EQ(plan.content.find("if "), std::string::npos) << plan.content;
  EXPECT_NE(plan.content.find("action(type=\"omfwd\""), std::string::npos);
  // And no second copy in /var/log: the journal is the box's.
  EXPECT_TRUE(plan.content.ends_with("stop\n")) << plan.content;
}

TEST(RsyslogPlanTest, TheQueueKeepsAMissingCollectorFromBlocking) {
  // Without these, a collector that stops answering blocks rsyslog,
  // and a firewall that stalls because its log server is down has
  // turned an audit convenience into an outage.
  auto plan = PlanRsyslog(ParseOk(WithTargets(
      "    - host: 10.0.0.5\n")));
  EXPECT_NE(plan.content.find("queue.type=\"LinkedList\""),
            std::string::npos) << plan.content;
  EXPECT_NE(plan.content.find("queue.timeoutEnqueue=\"0\""),
            std::string::npos) << plan.content;
  EXPECT_NE(plan.content.find("action.resumeRetryCount=\"-1\""),
            std::string::npos) << plan.content;
}

TEST(RsyslogPlanTest, TheRateIsTheQueuesPace) {
  // 500 a second by default: two milliseconds between lines.
  auto plan = PlanRsyslog(ParseOk(WithTargets(
      "    - host: 10.0.0.5\n"
      "    - host: 10.0.0.6\n      rate: 50\n")));
  EXPECT_NE(plan.content.find("queue.dequeueSlowdown=\"2000\""),
            std::string::npos) << plan.content;
  EXPECT_NE(plan.content.find("queue.dequeueSlowdown=\"20000\""),
            std::string::npos) << plan.content;
  EXPECT_NE(plan.content.find("queue.discardMark=\"9000\""),
            std::string::npos);
}

TEST(RsyslogPlanTest, TlsChecksTheCollectorAgainstItsCaAlone) {
  auto plan = PlanRsyslog(ParseOk(WithTargets(
      "    - host: 10.0.0.5\n      port: 6514\n      protocol: tls\n"
      "      ca: /etc/f/logging/10.0.0.5.pem\n"
      "      server_name: logs.example.net\n")));
  for (const char* want :
       {"StreamDriver=\"gtls\"", "StreamDriverMode=\"1\"",
        "StreamDriverAuthMode=\"x509/name\"",
        "StreamDriverPermittedPeers=\"logs.example.net\"",
        "StreamDriver.CAFile=\"/etc/f/logging/10.0.0.5.pem\"",
        "protocol=\"tcp\""}) {
    EXPECT_NE(plan.content.find(want), std::string::npos) << want;
  }
}

TEST(RsyslogPlanTest, FormatsAreTemplates) {
  auto plan = PlanRsyslog(ParseOk(WithTargets(
      "    - host: a\n      format: rfc5424\n"
      "    - host: b\n      format: json\n"
      "    - host: c\n")));
  EXPECT_NE(plan.content.find("template=\"RSYSLOG_SyslogProtocol23Format\""),
            std::string::npos);
  EXPECT_NE(plan.content.find("template=\"f_json\""), std::string::npos);
  EXPECT_NE(plan.content.find("template=\"RSYSLOG_TraditionalForwardFormat\""),
            std::string::npos);
  EXPECT_NE(plan.content.find("option.jsonf=\"on\""), std::string::npos);
}

TEST(RsyslogPlanTest, StreamsAreSelectedByIdentifier) {
  LogTarget t;
  t.streams = {"drops", "updates"};
  const auto f = LogFilter(t);
  EXPECT_NE(f.find("\"f-drops\""), std::string::npos);
  EXPECT_NE(f.find("\"f-update\""), std::string::npos);
  EXPECT_EQ(f.find("f-leases"), std::string::npos);
  t.streams = {"system"};
  EXPECT_NE(LogFilter(t).find("\"fd\""), std::string::npos);
  EXPECT_NE(LogFilter(t).find("\"f-backup\""), std::string::npos);
  EXPECT_NE(LogFilter(t).find("\"f-ssh-sync\""), std::string::npos);
  t.streams = {"updates"};
  EXPECT_NE(LogFilter(t).find("\"f-backup\""), std::string::npos);
  t.streams = {"changes"};
  EXPECT_NE(LogFilter(t).find("\"f-history\""), std::string::npos);
  t.streams = {"audit"};
  EXPECT_NE(LogFilter(t).find("audit user="), std::string::npos);
  t.streams = {"drops", "all"};
  EXPECT_EQ(LogFilter(t), "");
  auto plan = PlanRsyslog(ParseOk(WithTargets(
      "    - host: a\n      streams: [drops, leases]\n")));
  EXPECT_NE(plan.content.find("if $programname == \"f-drops\" or "),
            std::string::npos) << plan.content;
}

TEST(RsyslogValidate, NewSettingsAreHeldToTheirWords) {
  for (const char* bad :
       {"      format: xml\n", "      streams: [drops, kernel]\n",
        "      rate: -1\n      protocol: tcp\n", "      rate: 1000001\n",
        "      protocol: tls\n",
        "      protocol: tls\n      ca: /tmp/ca.pem\n",
        "      protocol: tls\n      ca: /etc/f/logging/../ui-users\n",
        "      ca: /etc/f/logging/a.pem\n",
        "      protocol: tls\n      ca: /etc/f/logging/a.pem\n"
        "      server_name: \"a b\"\n"}) {
    auto cfg = ParseSystemConfigString(
        WithTargets(std::string("    - host: 10.0.0.5\n") + bad));
    ASSERT_TRUE(cfg.has_value()) << bad;
    EXPECT_TRUE(Validate(*cfg).HasErrors()) << bad;
  }
}

TEST(RsyslogEdit, EverySettingIsWrittenAndReadBack) {
  LogTarget t;
  t.host = "10.0.0.5";
  t.port = 6514;
  t.protocol = "tls";
  t.format = "json";
  t.streams = {"system", "drops"};
  t.ca = "/etc/f/logging/10.0.0.5.pem";
  t.server_name = "logs.example.net";
  t.rate = 200;
  auto doc = SetLogRemote(kBase, t);
  ASSERT_TRUE(doc.has_value()) << doc.error();
  const auto cfg = ParseOk(*doc);
  ASSERT_EQ(cfg.log_targets.size(), 1u);
  const auto& got = cfg.log_targets[0];
  EXPECT_EQ(got.protocol, "tls");
  EXPECT_EQ(got.format, "json");
  EXPECT_EQ(got.streams, t.streams);
  EXPECT_EQ(got.ca, t.ca);
  EXPECT_EQ(got.server_name, t.server_name);
  EXPECT_EQ(got.rate, 200);
  t.ca.clear();
  EXPECT_FALSE(SetLogRemote(kBase, t).has_value());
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
