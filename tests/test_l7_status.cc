/// @file test_l7_status.cc
/// @brief What `show l7`, `show l7 flows` and `fctl status` say of f-l7
/// (f/l7_status.h), and how fwd keeps f-l7's report and names
/// (`L7Host::TakeDatagram`).

#include "f/l7_status.h"

#include <gtest/gtest.h>

#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "f/l7/report.h"
#include "f/l7_abi.h"
#include "f/l7_host.h"

namespace f {
namespace {

using json = nlohmann::json;

// Times and counts are the subject here.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

constexpr uint64_t kSec = 1'000'000'000;

auto TestRuleset() -> json {
  std::ifstream in(std::string(F_SOURCE_DIR) + "/tests/data/l7/l7.json");
  std::stringstream text;
  text << in.rdbuf();
  return json::parse(text.str(), nullptr, false);
}

auto Report(int64_t allowed, int64_t denied) -> json {
  return {{"v", 1},
          {"pid", 77},
          {"workers", 2},
          {"policy_id", 42},
          {"stamp", 0xABCDEF},
          {"rulesets_kept", 1},
          {"zones", 1},
          {"counters",
           {{"allowed", allowed},
            {"rulesets_offered", 4},
            {"ruleset_not_in_force", 13},
            {"ruleset_waits", 2},
            {"swept_moved", 5},
            {"decided_carried", 1},
            {"swept_gone", 2},
            {"decided_rule_gone", 1},
            {"swept_unknown", 1},
            {"ruleset_unknown", 1},
            {"denied", denied},
            {"cap_source", 2},
            {"cap_global", 1},
            {"unknown_zone", 0},
            {"pending", 5},
            {"retained", 3},
            {"released", 4},
            {"late_reinjected", 6},
            {"guard_resends", 7},
            {"frozen_resends", 8},
            {"link_sent", 11},
            {"link_fallback", 12},
            {"rsts", 20},
            {"deadline", 9},
            {"absent", 11},
            {"redecided", 1},
            {"term_accepted", 30},
            {"term_proxied", 21},
            {"term_onward", 5},
            {"term_denied", 3},
            {"term_connect_failed", 1},
            {"term_open", 2}}},
          {"limits",
           {{"per_source", 64},
            {"global", 8192},
            {"hello_timeout_ms", 5000},
            {"stall_ms", 30}}}};
}

TEST(L7ZonesTest, HeldPortsInTheCompilersWords) {
  auto zones = L7ZonesOf(TestRuleset());
  ASSERT_EQ(zones.size(), 1U);
  const auto& lan = zones[0];
  EXPECT_EQ(lan["zone"], "lan");
  EXPECT_EQ(lan["fail"], "closed");
  EXPECT_EQ(lan["names"], "drops");
  // Each held entry once, a port table by its name; a rule on tls.*
  // holds QUIC (UDP) too.
  EXPECT_EQ(lan["held"], json({"tcp/443", "udp/443", "tcp/80,8080",
                               "tcp/table web_ports"}));
  ASSERT_FALSE(lan["rules"].empty());
  EXPECT_EQ(lan["rules"][0]["rule"], 1);
  EXPECT_EQ(lan["rules"].back()["text"], "default allow");
  EXPECT_TRUE(lan["rules"].back()["rule"].is_null());
}

TEST(L7ZonesTest, NotARulesetHoldsNothing) {
  EXPECT_TRUE(L7ZonesOf(json(nullptr)).empty());
  EXPECT_TRUE(L7ZonesOf(json::object()).empty());
  EXPECT_TRUE(L7ZonesOf(json{{"zones", "lan"}}).empty());
}

TEST(L7ZonesTest, HeldTextOfARange) {
  EXPECT_EQ(L7HeldText({{"ports", {{8000, 8080}, {443, 443}}}}),
            "tcp/8000-8080,443");
  EXPECT_EQ(L7HeldText({{"proto", "udp"}, {"ports", {{443, 443}}}}),
            "udp/443");
  EXPECT_EQ(L7HeldText({{"ports", json::array()}, {"port_table", 3}}),
            "tcp/table 3");
}

TEST(L7StatusTest, OffSaysOffAndNothingElse) {
  L7StatusInput in;
  auto j = L7StatusJson(in);
  EXPECT_EQ(j["state"], "off");
  EXPECT_FALSE(j["up"].get<bool>());
  EXPECT_TRUE(j["heartbeat_age_ms"].is_null());
  EXPECT_TRUE(j["decisions_per_s"].is_null());
  EXPECT_TRUE(j["f_l7"].is_null());
  EXPECT_TRUE(j["drops"].is_null());
  EXPECT_TRUE(j["resets"].is_null());
  EXPECT_TRUE(j["reloads"].is_null());
}

TEST(L7StatusTest, EnabledWithNothingHeldIsIdle) {
  L7StatusInput in;
  in.enabled = true;
  in.connected = true;
  EXPECT_EQ(L7StatusJson(in)["state"], "idle");
}

TEST(L7StatusTest, TheHeartbeatSaysUpWaitingOrStale) {
  L7StatusInput in;
  in.enabled = true;
  in.holds = true;
  in.connected = true;
  in.now_ns = 100 * kSec;
  in.heartbeat_ns = 0;
  auto never = L7StatusJson(in);
  EXPECT_EQ(never["state"], "waiting");
  EXPECT_TRUE(never["heartbeat_age_ms"].is_null());
  in.heartbeat_ns = 100 * kSec - 250'000'000;
  auto fresh = L7StatusJson(in);
  EXPECT_EQ(fresh["state"], "up");
  EXPECT_EQ(fresh["heartbeat_age_ms"], 250);
  EXPECT_TRUE(fresh["up"].get<bool>());
  // A second is the datapath's own bound (l7::kHeartbeatStaleNs).
  in.heartbeat_ns = 100 * kSec - l7::kHeartbeatStaleNs - 1;
  auto stale = L7StatusJson(in);
  EXPECT_EQ(stale["state"], "stale");
  EXPECT_FALSE(stale["up"].get<bool>());
  // A fresh heartbeat with nobody connected is not up: the last f-l7
  // wrote it and went.
  in.heartbeat_ns = 100 * kSec;
  in.connected = false;
  EXPECT_FALSE(L7StatusJson(in)["up"].get<bool>());
}

TEST(L7StatusTest, DecisionsASecondFromTwoReports) {
  L7StatusInput in;
  in.enabled = true;
  in.holds = true;
  in.now_ns = 12 * kSec;
  in.before = L7Sample{.at_ns = 9 * kSec, .doc = Report(10, 5)};
  in.last = L7Sample{.at_ns = 11 * kSec, .doc = Report(40, 15)};
  auto j = L7StatusJson(in);
  // (40 + 15) - (10 + 5) over two seconds.
  EXPECT_DOUBLE_EQ(j["decisions_per_s"].get<double>(), 20.0);
  EXPECT_EQ(j["report_age_ms"], 1000);
  EXPECT_EQ(j["f_l7"]["pid"], 77);
  // An f-l7 that does not say its tables' entries: null, not 0.
  EXPECT_TRUE(j["f_l7"]["table_entries"].is_null());
  EXPECT_TRUE(j["f_l7"]["max_table_entries"].is_null());
  in.last->doc["table_entries"] = 120;
  in.last->doc["max_table_entries"] = 500;
  EXPECT_EQ(L7StatusJson(in)["f_l7"]["table_entries"], 120);
  EXPECT_EQ(L7StatusJson(in)["f_l7"]["max_table_entries"], 500);
  EXPECT_EQ(j["pending"]["now"], 5);
  EXPECT_EQ(j["pending"]["per_source_cap"], 64);
  EXPECT_EQ(j["pending"]["global_cap"], 8192);
  EXPECT_EQ(j["guarded"], 3);
  EXPECT_EQ(j["releases"], 4);
  EXPECT_EQ(j["late_reinjections"], 6);
  EXPECT_EQ(j["resends"]["guard"], 7);
  EXPECT_EQ(j["resends"]["released"], 8);
  EXPECT_EQ(j["link"]["sent"], 11);
  EXPECT_EQ(j["link"]["fallback"], 12);
  EXPECT_EQ(j["decided"]["at_deadline"], 9);
  EXPECT_EQ(j["decided"]["no_name"], 11);
  // Resets by reason: the caps are denies no rule made.
  EXPECT_EQ(j["resets"]["rule"], 12);
  EXPECT_EQ(j["resets"]["per_source_cap"], 2);
  EXPECT_EQ(j["resets"]["global_cap"], 1);
  EXPECT_EQ(j["counters"]["rsts"], 20);
  // `proxy to`: what became of the terminated connections.
  EXPECT_EQ(j["terminated"]["accepted"], 30);
  EXPECT_EQ(j["terminated"]["proxied"], 21);
  EXPECT_EQ(j["terminated"]["onward"], 5);
  EXPECT_EQ(j["terminated"]["denied"], 3);
  EXPECT_EQ(j["terminated"]["connect_failed"], 1);
  EXPECT_EQ(j["terminated"]["open"], 2);
  EXPECT_EQ(j["terminated"]["capped"], 0);
  // Reloads: what was decided by a ruleset not in force, and how.
  EXPECT_EQ(j["f_l7"]["stamp"], 0xABCDEF);
  EXPECT_EQ(j["reloads"]["offered_ahead"], 4);
  EXPECT_EQ(j["reloads"]["offers_refused"], 0);
  EXPECT_EQ(j["reloads"]["kept"], 1);
  EXPECT_EQ(j["reloads"]["decided_by_another"], 13);
  EXPECT_EQ(j["reloads"]["waited"], 2);
  EXPECT_EQ(j["reloads"]["refused_no_ruleset"], 1);
  // Allowed flows across a reload: moved with their rule (by a walk, or
  // written so), and failed closed.
  EXPECT_EQ(j["reloads"]["moved_with_their_rule"], 6);
  EXPECT_EQ(j["reloads"]["closed_rule_gone"], 3);
  EXPECT_EQ(j["reloads"]["closed_unknown"], 1);
}

TEST(L7StatusTest, OneReportHasNoRateAndARestartIsNotNegative) {
  L7StatusInput in;
  in.last = L7Sample{.at_ns = 2 * kSec, .doc = Report(1, 0)};
  EXPECT_TRUE(L7StatusJson(in)["decisions_per_s"].is_null());
  in.before = L7Sample{.at_ns = 1 * kSec, .doc = Report(500, 0)};
  EXPECT_DOUBLE_EQ(L7StatusJson(in)["decisions_per_s"].get<double>(), 0.0);
}

TEST(L7StatusTest, TheDatapathsDropsByReason) {
  L7StatusInput in;
  in.datapath.assign(l7::kStatNames.size(), 0);
  auto set = [&in](std::string_view name, uint64_t v) {
    for (size_t i = 0; i < l7::kStatNames.size(); ++i) {
      if (l7::kStatNames.at(i) == name) in.datapath[i] = v;
    }
  };
  set("syn", 100);
  set("frag_drop", 1);
  set("orphan", 2);
  set("copy_cap", 3);
  set("deny_drop", 4);
  set("reply_deny_drop", 5);
  set("unavailable_drop", 6);
  set("unavailable_bypass", 7);
  set("malformed", 8);
  set("unreachable", 9);
  set("tc_strip", 10);
  set("tc_rst_client", 11);
  set("reset_tx", 12);
  set("tc_fail", 13);
  set("local", 14);
  auto j = L7StatusJson(in);
  EXPECT_EQ(j["held"]["flows"], 100);
  EXPECT_EQ(j["drops"]["fragment"], 1);
  EXPECT_EQ(j["drops"]["orphan"], 2);
  EXPECT_EQ(j["drops"]["copy_cap"], 3);
  EXPECT_EQ(j["drops"]["denied_flow"], 9);
  EXPECT_EQ(j["drops"]["fail_closed"], 6);
  EXPECT_EQ(j["drops"]["malformed"], 17);
  EXPECT_EQ(j["bypassed"], 7);
  // Connections to the box itself, not held.
  EXPECT_EQ(j["to_the_box"], 14);
  // The tc companion's slots (milestone 7).
  EXPECT_EQ(j["fast_open_stripped"], 10);
  EXPECT_EQ(j["fail_mode_resets"]["both_ends"], 11);
  EXPECT_EQ(j["fail_mode_resets"]["client_only"], 12);
  EXPECT_EQ(j["drops"]["companion_failed"], 13);
  EXPECT_EQ(j["datapath"]["syn"], 100);
  EXPECT_EQ(j["datapath"].size(), l7::kStatNames.size());
}

TEST(L7NameTest, PatternsMatchAsAnOperatorMeansThem) {
  EXPECT_TRUE(L7NameMatches("*.tiktok.com", "www.tiktok.com"));
  EXPECT_FALSE(L7NameMatches("*.tiktok.com", "tiktok.com"));
  EXPECT_FALSE(L7NameMatches("*.tiktok.com", "www.tiktok.com.evil"));
  EXPECT_TRUE(L7NameMatches("tiktok", "www.TikTok.com"));
  EXPECT_TRUE(L7NameMatches("WWW.*", "www.example.org"));
  EXPECT_TRUE(L7NameMatches("*", "anything"));
  EXPECT_FALSE(L7NameMatches("a*b*c", "acb"));
  EXPECT_TRUE(L7NameMatches("a*b*c", "a-b-c"));
}

auto Entry(uint8_t state, uint8_t rule, uint16_t sport) -> L7FlowEntry {
  return {.family = 4,
          .src = "203.0.113.1",
          .dst = "198.51.100.9",
          .sport = sport,
          .dport = 443,
          .state = state,
          .rule = rule,
          .guard = 0,
          .idle_s = 2};
}

TEST(L7FlowsTest, StatesNamesAndThePattern) {
  const auto pending = static_cast<uint8_t>(l7::State::kPending);
  const auto allow = static_cast<uint8_t>(l7::State::kAllow);
  const auto deny = static_cast<uint8_t>(l7::State::kDeny);
  std::vector<L7FlowEntry> entries = {
      Entry(pending, l7::kRuleNone, 1), Entry(allow, 2, 2),
      Entry(deny, 0, 3), Entry(allow, l7::kRuleBypass, 4),
      Entry(0, 0, 5)};
  json names = json::object();
  names[L7FlowKey("203.0.113.1", 3, "198.51.100.9", 443)] = {
      {"name", "x.bad.example"},
      {"zone_id", 7},
      {"wire", {{"src", "10.0.0.2"}, {"sport", 40000}}}};
  // The newest first: a later entry idle for less goes before.
  entries[0].idle_s = 5;
  auto all = L7FlowsJson(entries, names, "", 100);
  ASSERT_EQ(all["flows"].size(), 4U);
  EXPECT_EQ(all["flows"][3]["state"], "pending");
  entries[0].idle_s = 2;
  all = L7FlowsJson(entries, names, "", 100);
  EXPECT_EQ(all["flows"][0]["state"], "pending");
  EXPECT_TRUE(all["flows"][0]["rule"].is_null());
  EXPECT_EQ(all["flows"][1]["state"], "allowed");
  EXPECT_EQ(all["flows"][1]["rule"], 2);
  EXPECT_TRUE(all["flows"][1]["name"].is_null());
  EXPECT_EQ(all["flows"][2]["state"], "denied");
  EXPECT_EQ(all["flows"][2]["name"], "x.bad.example");
  EXPECT_EQ(all["flows"][2]["client"]["src"], "10.0.0.2");
  EXPECT_EQ(all["flows"][3]["state"], "bypassed");
  EXPECT_EQ(all["flows"][0]["proto"], "tcp");
  EXPECT_EQ(all["by_state"]["allowed"], 1);
  // A QUIC flow's entry is UDP's.
  entries[1].proto = 17;
  EXPECT_EQ(L7FlowsJson(entries, names, "", 100)["flows"][1]["proto"],
            "udp");
  entries[1].proto = 6;
  EXPECT_EQ(all["named"], 1);
  auto bad = L7FlowsJson(entries, names, "*.bad.example", 100);
  ASSERT_EQ(bad["flows"].size(), 1U);
  EXPECT_EQ(bad["matched"], 1);
  EXPECT_TRUE(L7FlowsJson(entries, names, "good", 100)["flows"].empty());
  auto capped = L7FlowsJson(entries, names, "", 2);
  EXPECT_EQ(capped["shown"], 2);
  EXPECT_EQ(capped["matched"], 4);
}

// Two zones' rulesets as `L7ZonesOf` gives them: lan's rules by name
// start at its block's rule 3, dmz's at 0.
auto TwoZones() -> json {
  return json::array(
      {{{"zone", "lan"},
        {"zone_id", 7},
        {"rules",
         {{{"rule", 3}, {"line", 40}, {"text", "drop if tls ..."}},
          {{"rule", 4}, {"line", 41}, {"text", "redirect to wan"}},
          {{"rule", nullptr}, {"line", 43}, {"text", "default drop"}}}}},
       {{"zone", "dmz"},
        {"zone_id", 9},
        {"rules", {{{"rule", 0}, {"line", 50}, {"text", "allow if ..."}}}}}});
}

auto LanRules() -> ZoneRules {
  ZoneRules z;
  z.zone = "lan";
  LoadedRule r3;
  r3.log_rule_index = 3;
  r3.line = 12;
  r3.file = "zones/lan.fw";
  r3.text = "drop if pkt.dst_port == 443 and tls.sni in blocked";
  LoadedRule r4;
  r4.log_rule_index = 4;
  r4.line = 13;
  r4.file = "zones/lan.fw";
  r4.text = "redirect to wan";
  z.rules = {r3, r4};
  z.default_action.line = 15;
  z.default_action.file = "zones/lan.fw";
  return z;
}

TEST(L7FlowRulesTest, ARuleIsNamedByItsFileAndLineNotItsPlace) {
  const auto lan = LanRules();
  json answer = {{"flows",
                  {{{"state", "denied"}, {"rule", 0}, {"zone_id", 7}},
                   {{"state", "allowed"}, {"rule", 1}, {"zone_id", 7}},
                   {{"state", "denied"}, {"rule", 2}, {"zone_id", 7}}}}};
  PlaceL7FlowRules(&answer, TwoZones(), {{"lan", &lan}}, "");
  const auto& f = answer["flows"];
  EXPECT_EQ(f[0]["rule_at"], "zones/lan.fw:12");
  EXPECT_EQ(f[0]["rule_index"], 3);
  EXPECT_EQ(f[0]["zone"], "lan");
  EXPECT_EQ(f[0]["rule_text"],
            "drop if pkt.dst_port == 443 and tls.sni in blocked");
  EXPECT_EQ(f[1]["rule_at"], "zones/lan.fw:13");
  // The ruleset's last entry is the block's default.
  EXPECT_EQ(f[2]["rule_at"], "zones/lan.fw:15");
  EXPECT_FALSE(f[2].contains("rule_index"));
  // f-l7's own numbering stays where it was.
  EXPECT_EQ(f[0]["rule"], 0);
}

TEST(L7FlowRulesTest, AOneFilePolicyIsNamedByItsFile) {
  auto lan = LanRules();
  for (auto& r : lan.rules) r.file.clear();
  lan.rules[0].line = 56;
  json answer = {{"flows", {{{"state", "denied"}, {"rule", 0},
                             {"zone_id", 7}}}}};
  PlaceL7FlowRules(&answer, TwoZones(), {{"lan", &lan}}, "rules.fw");
  EXPECT_EQ(answer["flows"][0]["rule_at"], "rules.fw:56");
  EXPECT_EQ(answer["flows"][0]["rule_file"], "rules.fw");
  EXPECT_EQ(answer["flows"][0]["rule_line"], 56);
}

TEST(L7FlowRulesTest, TheZoneIsTheNoticesOrTheOnlyOne) {
  const auto lan = LanRules();
  // No notice (an allowed flow whose name is not kept): with two zones
  // holding flows, nothing says which.
  json two = {{"flows", {{{"state", "allowed"}, {"rule", 0}}}}};
  PlaceL7FlowRules(&two, TwoZones(), {{"lan", &lan}}, "rules.fw");
  EXPECT_FALSE(two["flows"][0].contains("rule_at"));
  // With one, that one.
  json one = two;
  json zones = json::array({TwoZones()[0]});
  PlaceL7FlowRules(&one, zones, {{"lan", &lan}}, "rules.fw");
  EXPECT_EQ(one["flows"][0]["rule_at"], "zones/lan.fw:12");
  // The notice names dmz, whose rule table is missing: the ruleset's
  // own line, in the policy's one file.
  json dmz = {{"flows", {{{"state", "allowed"}, {"rule", 0},
                          {"zone_id", 9}}}}};
  PlaceL7FlowRules(&dmz, TwoZones(), {{"lan", &lan}}, "rules.fw");
  EXPECT_EQ(dmz["flows"][0]["rule_at"], "rules.fw:50");
}

TEST(L7FlowRulesTest, UndecidedAndBypassedFlowsNameNoRule) {
  const auto lan = LanRules();
  json answer = {{"flows",
                  {{{"state", "pending"}, {"rule", nullptr}},
                   {{"state", "bypassed"}, {"rule", nullptr}},
                   {{"state", "denied"}, {"rule", 9}, {"zone_id", 7}}}}};
  PlaceL7FlowRules(&answer, TwoZones(), {{"lan", &lan}}, "rules.fw");
  for (const auto& f : answer["flows"]) {
    EXPECT_FALSE(f.contains("rule_at")) << f.dump();
  }
}

TEST(L7HostTest, ReportsAreKeptTwoDeepAndNamesByKey) {
  L7Host host;
  auto report = l7::EncodeTagged(l7::kReportTag, Report(1, 0));
  EXPECT_TRUE(host.TakeDatagram(report, 5 * kSec));
  ASSERT_TRUE(host.LastReport().has_value());
  EXPECT_FALSE(host.ReportBefore().has_value());
  EXPECT_TRUE(host.TakeDatagram(
      l7::EncodeTagged(l7::kReportTag, Report(9, 0)), 6 * kSec));
  EXPECT_EQ(host.LastReport()->at_ns, 6 * kSec);
  EXPECT_EQ(host.ReportBefore()->at_ns, 5 * kSec);

  l7::NameNotice n;
  n.key.family = l7::kFamilyIpv4;
  n.key.saddr = {203, 0, 113, 1};
  n.key.daddr = {198, 51, 100, 9};
  n.key.sport = 61000;
  n.key.dport = 443;
  n.name = "x.bad.example";
  EXPECT_TRUE(host.TakeDatagram(
      l7::EncodeTagged(l7::kNameTag, l7::NameNoticeJson(n)), 0));
  const auto key = L7FlowKey("203.0.113.1", 61000, "198.51.100.9", 443);
  ASSERT_TRUE(host.Names().contains(key));
  EXPECT_EQ(host.Names()[key]["name"], "x.bad.example");

  // Neither a report nor a name: refused, nothing kept.
  EXPECT_FALSE(host.TakeDatagram(std::vector<uint8_t>{'F', 'L', '7', 'Q'}, 0));
  EXPECT_FALSE(host.TakeDatagram(
      l7::EncodeTagged(l7::kNameTag, json{{"v", 1}}), 0));
}

TEST(L7HostTest, TheOldestNamesGoFirst) {
  L7Host host;
  l7::NameNotice n;
  n.key.family = l7::kFamilyIpv4;
  n.key.saddr = {203, 0, 113, 1};
  n.key.daddr = {198, 51, 100, 9};
  n.key.dport = 443;
  for (size_t i = 0; i < L7Host::kNamesKept + 10; ++i) {
    n.key.sport = static_cast<uint16_t>(1000 + i);
    n.name = "n.example";
    host.TakeDatagram(l7::EncodeTagged(l7::kNameTag, l7::NameNoticeJson(n)),
                      0);
  }
  EXPECT_EQ(host.Names().size(), L7Host::kNamesKept);
  EXPECT_FALSE(host.Names().contains(
      L7FlowKey("203.0.113.1", 1000, "198.51.100.9", 443)));
  EXPECT_TRUE(host.Names().contains(
      L7FlowKey("203.0.113.1", 1010, "198.51.100.9", 443)));
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f
