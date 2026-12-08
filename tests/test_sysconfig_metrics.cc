/// @file test_sysconfig_metrics.cc
/// @brief `metrics:` of the system configuration: parsed, validated,
/// edited, rendered for f-metrics, gated by the feature, and the unit
/// it implies.

#include <algorithm>
#include <string>

#include <gtest/gtest.h>

#include "f/sysconfig/edit.h"
#include "f/sysconfig/features.h"
#include "f/sysconfig/metrics.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/service_units.h"
#include "f/sysconfig/validate.h"

namespace f::sysconfig {
namespace {

constexpr const char* kBase =
    "zones:\n"
    "  lan: {}\n"
    "interfaces:\n"
    "  lan0:\n"
    "    mac: \"52:54:00:aa:bb:02\"\n"
    "    zone: lan\n"
    "    address: 192.168.0.1/24\n";

auto Parse(const std::string& text) -> SystemConfig {
  auto got = ParseSystemConfigString(text);
  EXPECT_TRUE(got.has_value());
  return got.value_or(SystemConfig{});
}

auto Codes(const SystemConfig& cfg) -> std::string {
  std::string out;
  for (const auto& d : Validate(cfg).diagnostics) out += d.code + " ";
  return out;
}

TEST(MetricsConfig, AbsentIsOffAndUnstated) {
  const auto cfg = Parse(kBase);
  EXPECT_FALSE(cfg.metrics.stated);
  EXPECT_FALSE(cfg.metrics.enabled);
  EXPECT_EQ(cfg.metrics.port, kMetricsPortDefault);
  EXPECT_TRUE(cfg.metrics.tls);
  EXPECT_FALSE(cfg.metrics.auth);
}

TEST(MetricsConfig, EveryKeyIsRead) {
  const auto cfg = Parse(std::string(kBase) +
                         "metrics:\n  enabled: on\n  port: 9300\n"
                         "  bind: 192.168.0.1\n  tls: off\n  auth: on\n");
  EXPECT_TRUE(cfg.metrics.stated);
  EXPECT_TRUE(cfg.metrics.enabled);
  EXPECT_EQ(cfg.metrics.port, 9300);
  EXPECT_EQ(cfg.metrics.bind, "192.168.0.1");
  EXPECT_FALSE(cfg.metrics.tls);
  EXPECT_TRUE(cfg.metrics.auth);
}

TEST(MetricsConfig, AnUnknownKeyOrWordIsRefused) {
  EXPECT_FALSE(ParseSystemConfigString(std::string(kBase) +
                                       "metrics:\n  enable: on\n"));
  EXPECT_FALSE(ParseSystemConfigString(std::string(kBase) +
                                       "metrics:\n  tls: maybe\n"));
  EXPECT_FALSE(ParseSystemConfigString(std::string(kBase) +
                                       "metrics: on\n"));
}

TEST(MetricsConfig, PortsTheBoxServesAreRefused) {
  for (const char* port : {"0", "70000", "443", "22", "53"}) {
    const auto cfg = Parse(std::string(kBase) +
                           "metrics:\n  enabled: on\n  port: " + port +
                           "\n");
    EXPECT_NE(Codes(cfg).find("SC090"), std::string::npos) << port;
  }
  const auto ok = Parse(std::string(kBase) + "metrics:\n  port: 9890\n");
  EXPECT_EQ(Codes(ok).find("SC090"), std::string::npos);
}

TEST(MetricsConfig, ABindIsAnAddress) {
  const auto cfg = Parse(std::string(kBase) + "metrics:\n  bind: lan0\n");
  EXPECT_NE(Codes(cfg).find("SC091"), std::string::npos);
}

TEST(MetricsConfig, PlainHttpWithoutAPasswordIsAWarningNotARefusal) {
  const auto cfg =
      Parse(std::string(kBase) +
            "metrics:\n  enabled: on\n  tls: off\n  auth: off\n");
  const auto vr = Validate(cfg);
  EXPECT_FALSE(vr.HasErrors());
  EXPECT_NE(Codes(cfg).find("SC092"), std::string::npos);
}

TEST(MetricsEdit, WritesTheSectionAndReplacesIt) {
  MetricsConfig m;
  m.enabled = true;
  m.port = 9300;
  m.auth = true;
  auto once = SetMetrics(kBase, m);
  ASSERT_TRUE(once.has_value()) << once.error();
  auto cfg = Parse(*once);
  EXPECT_TRUE(cfg.metrics.enabled);
  EXPECT_EQ(cfg.metrics.port, 9300);
  EXPECT_TRUE(cfg.metrics.auth);
  m.enabled = false;
  m.bind = "192.168.0.1";
  auto twice = SetMetrics(*once, m);
  ASSERT_TRUE(twice.has_value());
  // One section, not two.
  EXPECT_EQ(twice->find("metrics:"), twice->rfind("metrics:"));
  cfg = Parse(*twice);
  EXPECT_FALSE(cfg.metrics.enabled);
  EXPECT_EQ(cfg.metrics.bind, "192.168.0.1");
  // The rest of the document is untouched.
  EXPECT_NE(twice->find("address: 192.168.0.1/24"), std::string::npos);
}

TEST(MetricsEdit, AnInvalidValueChangesNothing) {
  MetricsConfig m;
  m.port = 443;
  EXPECT_FALSE(SetMetrics(kBase, m).has_value());
}

TEST(MetricsConf, IsWhatFMetricsReads) {
  auto cfg = Parse(std::string(kBase) +
                   "metrics:\n  enabled: on\n  port: 9300\n  auth: on\n");
  const auto text = PlanMetricsConf(cfg);
  EXPECT_NE(text.find("enabled=1\n"), std::string::npos);
  EXPECT_NE(text.find("port=9300\n"), std::string::npos);
  EXPECT_NE(text.find("bind=\n"), std::string::npos);
  EXPECT_NE(text.find("tls=1\n"), std::string::npos);
  EXPECT_NE(text.find("auth=1\n"), std::string::npos);
  // Off is said, not left out: a unit that is starting reads it.
  EXPECT_NE(PlanMetricsConf(Parse(kBase)).find("enabled=0\n"),
            std::string::npos);
}

TEST(MetricsUnit, WantedOnlyWhenEnabled) {
  auto has = [](const SystemConfig& cfg) {
    for (const auto& u : PlanServiceUnits(cfg)) {
      if (u.unit == "f-metrics.service") return u.wanted;
    }
    ADD_FAILURE() << "f-metrics.service is not planned";
    return false;
  };
  EXPECT_FALSE(has(Parse(kBase)));
  EXPECT_TRUE(has(Parse(std::string(kBase) +
                        "metrics:\n  enabled: on\n")));
}

TEST(MetricsFeature, OnForAnApplianceAndAHostOffForANode) {
  EXPECT_TRUE(ProfileDefault(Profile::kAppliance, Feature::kMetrics));
  EXPECT_TRUE(ProfileDefault(Profile::kHost, Feature::kMetrics));
  EXPECT_FALSE(ProfileDefault(Profile::kKubernetes, Feature::kMetrics));
  EXPECT_EQ(UnitFeatures("f-metrics.service"),
            std::vector<Feature>{Feature::kMetrics});
}

TEST(MetricsFeature, EnabledWhileOffIsAContradiction) {
  FeatureSet off;
  off.Set(Feature::kMetrics, false, FeatureOrigin::kProfile);
  const auto cfg =
      Parse(std::string(kBase) + "metrics:\n  enabled: on\n");
  bool found = false;
  for (const auto& d : CheckFeatures(cfg, off)) {
    found = found || d.message.find("metrics") != std::string::npos;
  }
  EXPECT_TRUE(found);
  EXPECT_FALSE(GateUnit("f-metrics.service", &cfg, off).allowed);
  // Configured off, a box with the feature off has nothing to say.
  EXPECT_TRUE(CheckFeatures(Parse(kBase), off).empty());
}

}  // namespace
}  // namespace f::sysconfig
