/// @file test_ui_conntrack.cc
/// @brief Traffic, Connections: the timeouts by kind, the table's fill
/// level, and what a request to set a timeout or forget flows must say.

#include <string>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/conntrack_page.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

// fd 0.18's `GetStatus().conntrack` on a quiet box.
auto Status() -> json {
  return json::parse(R"({
    "enabled": true, "timeout_s": 86400, "closed_timeout_s": 10,
    "timeouts": {"tcp_established": 86400, "tcp_opening": 60,
                 "tcp_closing": 300, "tcp_closed": 10, "udp": 60,
                 "udp_stream": 300, "icmp": 30, "other": 600},
    "marks": true, "capacity": 65536, "capacity6": 0,
    "pressure_scale": 1000, "closed": 0, "gc_interval_s": 10,
    "entries": 4, "entries6": 0, "total_evicted": 0})");
}

auto Has(const std::string& text, const std::string& what) -> bool {
  return text.find(what) != std::string::npos;
}

TEST(ConnKinds, AreTheEightTheCliLists) {
  ASSERT_EQ(ConnKinds().size(), 8U);
  EXPECT_STREQ(ConnKinds().front().key, "tcp_established");
  EXPECT_STREQ(ConnKinds().front().name, "tcp-established");
  EXPECT_STREQ(ConnKinds().back().key, "other");
  EXPECT_EQ(ConnKindWord("udp_stream"), "udp-stream");
  for (const auto& k : ConnKinds()) {
    EXPECT_EQ(ConnKindWord(k.key), k.name);
  }
}

TEST(IdleSpan, IsTheLargestUnitThatIsExact) {
  EXPECT_EQ(IdleSpanWords(86400), "1d");
  EXPECT_EQ(IdleSpanWords(7200), "2h");
  EXPECT_EQ(IdleSpanWords(300), "5m");
  EXPECT_EQ(IdleSpanWords(90), "90s");
  EXPECT_EQ(IdleSpanWords(3601), "3601s");
  EXPECT_EQ(IdleSpanWords(0), "0s");
}

TEST(ConntrackSettings, ListEveryKindWithWhatIsSetAndWhatAppliesNow) {
  const auto v = ConntrackSettingsView(Status());
  ASSERT_TRUE(v["known"].get<bool>());
  ASSERT_EQ(v["kinds"].size(), 8U);
  EXPECT_EQ(v["kinds"][0]["key"], "tcp_established");
  EXPECT_EQ(v["kinds"][0]["set_s"], 86400);
  EXPECT_EQ(v["kinds"][0]["set"], "1d");
  EXPECT_FALSE(v["kinds"][0]["shortened"].get<bool>());
  EXPECT_EQ(v["kinds"][3]["name"], "tcp-closed");
  EXPECT_EQ(v["kinds"][3]["set"], "10s");
  EXPECT_EQ(v["gc_interval_s"], 10);
  EXPECT_EQ(v["fill"]["state"], "good");
  EXPECT_EQ(v["fill"]["words"], "4 of 65,536 flows (under 0.01%)");
  auto some = Status();
  some["entries"] = 131;
  EXPECT_EQ(ConntrackSettingsView(some)["fill"]["words"],
            "131 of 65,536 flows (0.20%)");
  EXPECT_EQ(v["fill"]["pressure"], "");
  EXPECT_EQ(v["fill"]["v6"], "");
}

TEST(ConntrackSettings, UnderPressureEveryTimeoutIsShortenedAndSaidSo) {
  auto ct = Status();
  ct["entries"] = 52429;
  ct["pressure_scale"] = 500;
  ct["capacity6"] = 65536;
  ct["entries6"] = 1311;
  const auto v = ConntrackSettingsView(ct);
  EXPECT_EQ(v["fill"]["state"], "warn");
  EXPECT_EQ(v["fill"]["words"], "52,429 of 65,536 flows (80%)");
  EXPECT_TRUE(Has(v["fill"]["pressure"], "every idle timeout is at 50%"));
  EXPECT_EQ(v["fill"]["v6"], "1,311 of 65,536 IPv6 (2%)");
  EXPECT_EQ(v["kinds"][0]["now_s"], 43200);
  EXPECT_EQ(v["kinds"][0]["now"], "12h");
  EXPECT_TRUE(v["kinds"][0]["shortened"].get<bool>());
  // What is set is still what is set.
  EXPECT_EQ(v["kinds"][0]["set_s"], 86400);
}

TEST(ConntrackSettings, AFullTableIsNotMerelyUnderPressure) {
  auto ct = Status();
  ct["entries"] = 65536;
  ct["pressure_scale"] = 333;
  const auto v = ConntrackSettingsView(ct);
  EXPECT_EQ(v["fill"]["state"], "bad");
  EXPECT_TRUE(Has(v["fill"]["pressure"], "The table is full"));
  EXPECT_EQ(v["fill"]["words"], "65,536 of 65,536 flows (100%)");
}

TEST(ConntrackSettings, ABundleWithoutMarksHoldsEstablishedToTheOldTimeout) {
  auto ct = Status();
  ct["marks"] = false;
  ct["timeout_s"] = 300;
  const auto v = ConntrackSettingsView(ct);
  EXPECT_FALSE(v["marks"].get<bool>());
  EXPECT_EQ(v["kinds"][0]["now_s"], 300);
  EXPECT_TRUE(v["kinds"][0]["shortened"].get<bool>());
  EXPECT_FALSE(v["kinds"][1]["shortened"].get<bool>());
}

TEST(ConntrackSettings, AnFdThatSaysNothingIsNotATableOfZeros) {
  EXPECT_FALSE(ConntrackSettingsView(json())["known"].get<bool>());
  EXPECT_FALSE(ConntrackSettingsView(json::object())["known"].get<bool>());
  // An fd from before the kinds: one timeout, no `timeouts`.
  EXPECT_FALSE(ConntrackSettingsView(
                   json{{"enabled", true}, {"timeout_s", 300}})["known"]
                   .get<bool>());
}

TEST(ConntrackEdits, OnlyWhatDiffersIsSet) {
  // The sheet posts all eight; two were changed.
  json form;
  for (const auto& k : ConnKinds()) {
    form[k.key] = std::to_string(
        Status()["timeouts"][k.key].get<int>());
  }
  form["tcp_established"] = "7200";
  form["udp"] = 120;
  const auto edits = ConntrackEdits(Status(), form);
  ASSERT_TRUE(edits.has_value()) << edits.error();
  ASSERT_EQ(edits->size(), 2U);
  EXPECT_EQ((*edits)[0].key, "tcp_established");
  EXPECT_EQ((*edits)[0].name, "tcp-established");
  EXPECT_EQ((*edits)[0].seconds, 7200);
  EXPECT_EQ((*edits)[0].was, 86400);
  EXPECT_EQ((*edits)[1].key, "udp");
  EXPECT_EQ((*edits)[1].seconds, 120);
}

TEST(ConntrackEdits, WhatIsNotATimeoutIsRefusedWithNothingToApply) {
  const auto ct = Status();
  for (const auto& [value, why] :
       {std::pair{"0", "is not from 1 to 2592000"},
        std::pair{"2592001", "is not from 1 to 2592000"},
        std::pair{"5m", "is not a whole number of seconds"},
        std::pair{"-5", "is not a whole number of seconds"},
        std::pair{"1e3", "is not a whole number of seconds"},
        std::pair{"60; reboot", "is not a whole number of seconds"}}) {
    const auto edits = ConntrackEdits(ct, {{"udp", value}});
    ASSERT_FALSE(edits.has_value()) << value;
    EXPECT_TRUE(Has(edits.error(), why)) << edits.error();
    EXPECT_TRUE(Has(edits.error(), "udp")) << edits.error();
  }
  // One bad field refuses the whole form: nothing is half applied.
  const auto mixed =
      ConntrackEdits(ct, {{"tcp_opening", "30"}, {"udp", "x"}});
  EXPECT_FALSE(mixed.has_value());
  // A key that is not a kind, whatever it carries.
  const auto other = ConntrackEdits(
      ct, {{"udp", "30"}, {"gc_interval:1\ntimeout", "5"}});
  ASSERT_FALSE(other.has_value());
  EXPECT_TRUE(Has(other.error(), "is not a kind of flow"));
  // Nothing differs.
  const auto same = ConntrackEdits(ct, {{"udp", "60"}, {"icmp", ""}});
  ASSERT_FALSE(same.has_value());
  EXPECT_TRUE(Has(same.error(), "nothing to change"));
  // And with no answer from fd there is nothing to compare with.
  EXPECT_FALSE(ConntrackEdits(json(), {{"udp", "30"}}).has_value());
}

TEST(ForgetRequest, OneFlowIsNamedAsItsRowNamesIt) {
  const auto one = ForgetRequest({{"proto", "tcp"},
                                  {"src", "10.9.0.2"},
                                  {"src_port", 40000},
                                  {"dst", "203.0.113.10"},
                                  {"dst_port", "22"}});
  ASSERT_TRUE(one.has_value()) << one.error();
  EXPECT_EQ(*one, (json{{"proto", "tcp"},
                        {"src", "10.9.0.2"},
                        {"src_port", 40000},
                        {"dst", "203.0.113.10"},
                        {"dst_port", 22}}));
  EXPECT_EQ(ForgetWords(*one), "tcp 10.9.0.2:40000 203.0.113.10:22");
  // A protocol without ports, and IPv6.
  const auto ping = ForgetRequest({{"proto", "icmp6"},
                                   {"src", "2001:db8::2"},
                                   {"dst", "2001:db8::1"}});
  ASSERT_TRUE(ping.has_value()) << ping.error();
  EXPECT_EQ((*ping)["src_port"], 0);
  EXPECT_EQ(ForgetWords(*ping), "icmp6 2001:db8::2 2001:db8::1");
  const auto v6 = ForgetRequest({{"proto", "tcp"},
                                 {"src", "2001:db8::2"},
                                 {"src_port", 5000},
                                 {"dst", "2001:db8::1"},
                                 {"dst_port", 443}});
  ASSERT_TRUE(v6.has_value());
  EXPECT_EQ(ForgetWords(*v6), "tcp [2001:db8::2]:5000 [2001:db8::1]:443");
}

TEST(ForgetRequest, WhatIsNotAFlowIsRefusedBeforeFdIsAsked) {
  EXPECT_FALSE(ForgetRequest(json::array()).has_value());
  EXPECT_FALSE(ForgetRequest(json::object()).has_value());
  const auto bad_addr = ForgetRequest(
      {{"proto", "tcp"}, {"src", "10.9.0.2; rm"}, {"dst", "10.9.0.1"}});
  ASSERT_FALSE(bad_addr.has_value());
  EXPECT_TRUE(Has(bad_addr.error(), "is not an address"));
  EXPECT_FALSE(ForgetRequest({{"proto", "tcp"},
                              {"src", "example.com"},
                              {"dst", "10.9.0.1"}})
                   .has_value());
  const auto bad_port = ForgetRequest({{"proto", "tcp"},
                                       {"src", "10.9.0.2"},
                                       {"src_port", "70000"},
                                       {"dst", "10.9.0.1"}});
  ASSERT_FALSE(bad_port.has_value());
  EXPECT_TRUE(Has(bad_port.error(), "is not a port"));
  EXPECT_FALSE(ForgetRequest({{"proto", "TCP\n"},
                              {"src", "10.9.0.2"},
                              {"dst", "10.9.0.1"}})
                   .has_value());
}

TEST(ForgetRequest, EveryFlowNeedsTheWordTyped) {
  const auto all =
      ForgetRequest({{"all", true}, {"confirm", "forget all"}});
  ASSERT_TRUE(all.has_value()) << all.error();
  EXPECT_EQ(*all, (json{{"all", true}}));
  EXPECT_EQ(ForgetWords(*all), "every flow");
  for (const json& body :
       {json{{"all", true}}, json{{"all", true}, {"confirm", ""}},
        json{{"all", true}, {"confirm", "Forget All"}},
        json{{"all", true}, {"confirm", "yes"}},
        json{{"all", "true"}, {"confirm", "forget all"}},
        json{{"all", false}, {"confirm", "forget all"}}}) {
    const auto no = ForgetRequest(body);
    ASSERT_FALSE(no.has_value()) << body.dump();
    EXPECT_TRUE(Has(no.error(), "type 'forget all'")) << no.error();
  }
  // `all` beside a flow is still all-or-nothing: the word decides.
  EXPECT_FALSE(ForgetRequest({{"all", true},
                              {"proto", "tcp"},
                              {"src", "10.9.0.2"},
                              {"dst", "10.9.0.1"}})
                   .has_value());
}

}  // namespace
}  // namespace einheit::adapters::fw
