/// @file test_confd_observe.cc
/// @brief f-confd's `observe` and `metrics_password` verbs: what an
/// observer is told, how often f-update is asked, and what the
/// credentials file may hold.

#include <string>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "f/confd/observe_verbs.h"
#include "f/sysconfig/parse.h"

namespace f::confd {
namespace {

namespace proto = einheit::cli::protocol;
using json = nlohmann::json;

auto Running() -> std::optional<sysconfig::SystemConfig> {
  auto cfg = sysconfig::ParseSystemConfigString(
      "zones:\n  lan: {}\n"
      "interfaces:\n  lan0:\n    zone: lan\n    address: 10.0.0.1/24\n"
      "services:\n  dhcp:\n    - zone: lan\n"
      "      range: 10.0.0.100-10.0.0.149\n"
      "metrics:\n  enabled: on\n  auth: on\n");
  EXPECT_TRUE(cfg.has_value());
  if (!cfg) return std::nullopt;
  return *cfg;
}

auto Body(const proto::Response& r) -> json {
  return json::parse(std::string(r.data.begin(), r.data.end()), nullptr,
                     false);
}

TEST(Observe, RangeSizes) {
  EXPECT_EQ(Ipv4RangeSize("10.0.0.100", "10.0.0.149"), 50u);
  EXPECT_EQ(Ipv4RangeSize("10.0.0.1", "10.0.0.1"), 1u);
  EXPECT_EQ(Ipv4RangeSize("10.0.1.0", "10.0.0.0"), 0u);
  EXPECT_EQ(Ipv4RangeSize("nope", "10.0.0.1"), 0u);
}

TEST(Observe, SaysTheConfigurationPlane) {
  ObserveSources src;
  src.commits = [] { return std::size_t{7}; };
  src.confirm = [] {
    return std::optional<json>(
        json{{"pending", 8}, {"rollback_to", 7}, {"deadline_s", 1200}});
  };
  src.running = Running;
  src.now = [] { return std::int64_t{1000}; };
  const auto j = ObserveJson(src, json{{"installed", "0.17.0-1"}});
  EXPECT_EQ(j["commits"], 7);
  EXPECT_TRUE(j["confirm"]["open"].get<bool>());
  EXPECT_EQ(j["confirm"]["deadline_s"], 1200);
  ASSERT_EQ(j["dhcp"].size(), 1u);
  EXPECT_EQ(j["dhcp"][0]["zone"], "lan");
  EXPECT_EQ(j["dhcp"][0]["pool_size"], 50);
  EXPECT_EQ(j["dhcp"][0]["ranges"][0][0], "10.0.0.100");
  EXPECT_TRUE(j["metrics"]["enabled"].get<bool>());
  EXPECT_TRUE(j["metrics"]["auth"].get<bool>());
  EXPECT_EQ(j["update"]["installed"], "0.17.0-1");
  EXPECT_FALSE(j["dns"].get<bool>());
}

TEST(Observe, NoWindowNoConfigurationIsSaidSo) {
  ObserveSources src;
  src.confirm = [] { return std::optional<json>(); };
  src.running = [] { return std::optional<sysconfig::SystemConfig>(); };
  const auto j = ObserveJson(src, nullptr);
  EXPECT_FALSE(j["confirm"]["open"].get<bool>());
  EXPECT_TRUE(j["dhcp"].empty());
  EXPECT_TRUE(j["metrics"].is_null());
  EXPECT_TRUE(j["update"].is_null());
}

TEST(Observe, FUpdateIsAskedAtMostOnceAMinute) {
  int asked = 0;
  std::int64_t now = 1000;
  ObserveSources src;
  src.update = [&] {
    ++asked;
    return json{{"n", asked}};
  };
  src.now = [&] { return now; };
  auto verb = ObserveVerb(src);
  proto::Request req;
  req.command = kObserveVerb;
  EXPECT_EQ(Body(verb(req))["update"]["n"], 1);
  now += 30;
  EXPECT_EQ(Body(verb(req))["update"]["n"], 1);
  now += 31;
  EXPECT_EQ(Body(verb(req))["update"]["n"], 2);
  EXPECT_EQ(asked, 2);
  req.args = {"x"};
  EXPECT_EQ(verb(req).status, proto::ResponseStatus::Error);
}

TEST(MetricsPassword, TheHashsShapeIsHeld) {
  EXPECT_TRUE(IsPbkdf2Hash("pbkdf2-sha256$200000$c2FsdA==$aGFzaA=="));
  EXPECT_FALSE(IsPbkdf2Hash("plain-password"));
  EXPECT_FALSE(IsPbkdf2Hash("pbkdf2-sha256$x$c2FsdA==$aGFzaA=="));
  EXPECT_FALSE(IsPbkdf2Hash("pbkdf2-sha256$1$c2Fs\ndA==$aGFzaA=="));
  EXPECT_FALSE(IsPbkdf2Hash("md5$1$a$b"));
}

TEST(MetricsPassword, WritesOneAccountAndRestarts) {
  std::string path, text;
  int restarts = 0;
  auto verb = MetricsPasswordVerb(
      "/x/metrics-users",
      [&](const std::string& p, const std::string& t) {
        path = p;
        text = t;
        return std::string();
      },
      [&] { ++restarts; });
  proto::Request req;
  req.args = {"prometheus", "pbkdf2-sha256$1000$c2FsdA==$aGFzaA=="};
  EXPECT_EQ(verb(req).status, proto::ResponseStatus::Ok);
  EXPECT_EQ(path, "/x/metrics-users");
  EXPECT_NE(text.find("prometheus:pbkdf2-sha256$1000$"), std::string::npos);
  EXPECT_EQ(restarts, 1);
  // Cleared: comments only.
  req.args.clear();
  EXPECT_EQ(verb(req).status, proto::ResponseStatus::Ok);
  EXPECT_EQ(text.find(':'), std::string::npos);
}

TEST(MetricsPassword, APasswordOrAStrangeUserIsRefused) {
  bool wrote = false;
  auto verb = MetricsPasswordVerb(
      "/x",
      [&](const std::string&, const std::string&) {
        wrote = true;
        return std::string();
      },
      nullptr);
  proto::Request req;
  req.args = {"prometheus", "hunter2"};
  EXPECT_EQ(verb(req).status, proto::ResponseStatus::Error);
  req.args = {"a:b", "pbkdf2-sha256$1000$c2FsdA==$aGFzaA=="};
  EXPECT_EQ(verb(req).status, proto::ResponseStatus::Error);
  req.args = {"a"};
  EXPECT_EQ(verb(req).status, proto::ResponseStatus::Error);
  EXPECT_FALSE(wrote);
}

TEST(ObserveFacts, BackupsAreCountedAndTheirRunsJudged) {
  const auto status = nlohmann::json::parse(R"({
    "ok": true, "feature": true, "on_calendar": "daily", "total_bytes": 300,
    "backups": [{"at_s": 100, "trigger": "manual"},
                {"at_s": 200, "trigger": "schedule"}]})");
  const auto f = BackupFacts(
      status, {{"schedule", "success"}, {"change", "exit-code"},
               {"never", ""}});
  EXPECT_EQ(f["count"], 2);
  EXPECT_EQ(f["bytes"], 300);
  EXPECT_EQ(f["last_s"], 200);
  EXPECT_EQ(f["last_trigger"], "schedule");
  EXPECT_EQ(f["runs_ok"]["schedule"], true);
  EXPECT_EQ(f["runs_ok"]["change"], false);
  EXPECT_FALSE(f["runs_ok"].contains("never"));
  EXPECT_TRUE(BackupFacts(nullptr, {}).is_null());
  EXPECT_TRUE(BackupFacts({{"ok", false}}, {}).is_null());
}

TEST(ObserveFacts, HistorySaysItsPushOnlyOnceThereIsOne) {
  auto f = HistoryFacts(nlohmann::json::parse(R"({
    "ok": true, "commits": 7, "remote": "git@x:y", "behind": true,
    "push": {"ok": false, "at_s": 50, "pushed_s": 40}})"));
  EXPECT_EQ(f["commits"], 7);
  EXPECT_EQ(f["remote"], true);
  EXPECT_EQ(f["behind"], true);
  EXPECT_EQ(f["push_s"], 40);
  EXPECT_EQ(f["push_ok"], false);
  f = HistoryFacts({{"ok", true}, {"commits", 1}, {"remote", ""}});
  EXPECT_TRUE(f["push_ok"].is_null());
  EXPECT_EQ(f["remote"], false);
}

}  // namespace
}  // namespace f::confd
