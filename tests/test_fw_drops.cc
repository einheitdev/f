/// @file test_fw_drops.cc
/// @brief What `show drops` and `show zones` put on the screen for the
/// drop events and the verdict counters, and the findings they are not
/// allowed to spell the same way.
///
/// A policy that records no drops, a policy that records them and has
/// dropped nothing, and a zone that counts nothing beside one that
/// counted nothing are different facts with different remedies. Each
/// test feeds two payloads a careless renderer would collapse into one
/// screen and requires the screens to differ.

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "adapters/fw/adapter.h"
#include "einheit/cli/command_tree.h"
#include "einheit/cli/protocol/envelope.h"
#include "einheit/cli/render/table.h"
#include "einheit/cli/render/terminal_caps.h"
#include "support/command_spec.h"

namespace {

using json = nlohmann::json;
namespace cli = einheit::cli;
namespace proto = cli::protocol;
namespace render = cli::render;

class ShowDropsTest : public ::testing::Test {
 protected:
  void SetUp() override {
    adapter_ = einheit::adapters::fw::NewFwAdapter();
    commands_ = adapter_->Commands();
  }

  auto Spec(const std::string& path) -> const cli::CommandSpec* {
    return f::test::FindSpec(commands_, path);
  }

  auto Render(const std::string& path, const json& data) -> std::string {
    const auto* spec = Spec(path);
    EXPECT_NE(spec, nullptr);
    if (spec == nullptr) return {};
    auto s = data.dump();
    proto::Response resp{
        .id = "t",
        .status = proto::ResponseStatus::Ok,
        .data = {s.begin(), s.end()},
    };
    std::ostringstream out;
    render::TerminalCaps caps{};
    caps.colors = render::ColorDepth::None;
    caps.width = 240;
    caps.height = 60;
    caps.unicode = false;
    render::Renderer r(out, caps, render::OutputFormat::Table);
    adapter_->RenderResponse(*spec, resp, r);
    return out.str();
  }

  static auto Has(const std::string& hay, const std::string& needle)
      -> bool {
    return hay.find(needle) != std::string::npos;
  }

  /// One event as fd's DropEventToJson writes it.
  static auto Event(int rule_index, const std::string& rule, int line)
      -> json {
    return {{"seq", 1},
            {"time_ns", 1'765'000'000'000'000'000LL},
            {"zone", "wan"},
            {"hook", "xdp"},
            {"rule_index", rule_index},
            {"rule", rule},
            {"line", line},
            {"policy_id", 7},
            {"policy_match", "match"},
            {"ifindex", 3},
            {"interface", "wan0"},
            {"endpoint", ""},
            {"ident", 0},
            {"family", 4},
            {"proto", "tcp"},
            {"src", "203.0.113.7"},
            {"dst", "192.0.2.10"},
            {"src_port", 40000},
            {"dst_port", 22},
            {"tcp_flags", "syn"}};
  }

  static auto Reply(bool enabled, const json& events, int recorded = 0,
                    int suppressed = 0, int lost = 0) -> json {
    json stats = json::object();
    if (enabled) {
      stats = {{"recorded", recorded},
               {"suppressed", suppressed},
               {"lost", lost}};
    }
    return {{"enabled", enabled}, {"events", events}, {"next", 0},
            {"stats", stats},     {"evicted", 0},     {"decode_errors", 0}};
  }

  static auto Zone(const std::string& name, const json& stats) -> json {
    return {{"zone", name},
            {"interfaces", json::array({name + "0"})},
            {"redirects_to", json::array()},
            {"masquerades", false},
            {"attached", json::array({name + "0"})},
            {"attached_count", 1},
            {"xdp_mode", "native"},
            {"stats", stats},
            {"drop_events", 0}};
  }

  static auto Counted(std::uint64_t allowed, std::uint64_t allowed_bytes,
                      std::uint64_t dropped, std::uint64_t dropped_bytes)
      -> json {
    return {{"enabled", true},
            {"allowed", {{"packets", allowed}, {"bytes", allowed_bytes}}},
            {"dropped", {{"packets", dropped}, {"bytes", dropped_bytes}}}};
  }

  std::unique_ptr<cli::ProductAdapter> adapter_;
  // Commands() returns by value; FindSpec points into this copy.
  std::vector<cli::CommandSpec> commands_;
};

TEST_F(ShowDropsTest, CommandExists) {
  const auto* spec = Spec("show drops");
  ASSERT_NE(spec, nullptr);
  EXPECT_EQ(spec->wire_command, "show_drops");
}

TEST_F(ShowDropsTest, ADropNamesThePacketAndTheRule) {
  auto out = Render("show drops", Reply(true, json::array({Event(
      1, "drop if pkt.proto == tcp and pkt.dst_port == 22", 5)}), 1));
  EXPECT_TRUE(Has(out, "wan"));
  EXPECT_TRUE(Has(out, "wan0"));
  EXPECT_TRUE(Has(out, "203.0.113.7:40000"));
  EXPECT_TRUE(Has(out, "192.0.2.10:22"));
  EXPECT_TRUE(Has(out, "syn"));
  EXPECT_TRUE(Has(out, "drop if pkt.proto == tcp and pkt.dst_port == 22"));
  EXPECT_TRUE(Has(out, "line 5"));
  EXPECT_TRUE(Has(out, "1 recorded"));
}

TEST_F(ShowDropsTest, RecordingNothingAndDroppingNothingReadDifferently) {
  // The policy records none: say how to turn it on. The policy records
  // and nothing was dropped: say that, and do not suggest the remedy.
  auto off = Render("show drops", Reply(false, json::array()));
  auto quiet = Render("show drops", Reply(true, json::array()));
  EXPECT_NE(off, quiet);
  EXPECT_TRUE(Has(off, "records no drop events"));
  EXPECT_TRUE(Has(off, "drop_events = on"));
  EXPECT_TRUE(Has(quiet, "no drops recorded"));
  EXPECT_FALSE(Has(quiet, "drop_events = on"));
  EXPECT_TRUE(Has(quiet, "0 recorded"));
}

TEST_F(ShowDropsTest, WhatTheRateSuppressedAndTheRingLostIsSaid) {
  // The events are a sample; the tally says of what.
  auto out = Render("show drops", Reply(true, json::array({Event(
      -1, "default drop", 9)}), 100, 4321, 7));
  EXPECT_TRUE(Has(out, "100 recorded"));
  EXPECT_TRUE(Has(out, "4321 past the rate"));
  EXPECT_TRUE(Has(out, "7 lost"));
  EXPECT_TRUE(Has(out, "default drop"));
}

TEST_F(ShowDropsTest, ARuleOfAnEarlierPolicyIsNotShownAsThisOnes) {
  auto ev = Event(1, "", 0);
  ev["policy_match"] = "differs";
  auto out = Render("show drops", Reply(true, json::array({ev}), 1));
  EXPECT_TRUE(Has(out, "rule 1 of an earlier policy"));
}

TEST_F(ShowDropsTest, AnUnnamedRuleStillSaysWhichAndTheDefaultSaysSo) {
  auto unnamed = Render("show drops",
                        Reply(true, json::array({Event(3, "", 0)}), 1));
  EXPECT_TRUE(Has(unnamed, "rule 3"));
  auto dflt = Render("show drops",
                     Reply(true, json::array({Event(-1, "", 0)}), 1));
  EXPECT_TRUE(Has(dflt, "default drop"));
}

TEST_F(ShowDropsTest, AProtocolWithoutPortsShowsNoneAndIpv6IsBracketed) {
  auto icmp = Event(0, "drop if pkt.proto == icmp", 2);
  icmp["proto"] = "icmp";
  icmp["src_port"] = 0;
  icmp["dst_port"] = 0;
  icmp["tcp_flags"] = "";
  auto out = Render("show drops", Reply(true, json::array({icmp}), 1));
  EXPECT_TRUE(Has(out, "203.0.113.7"));
  EXPECT_FALSE(Has(out, "203.0.113.7:0"));
  auto v6 = Event(0, "drop", 2);
  v6["family"] = 6;
  v6["src"] = "2001:db8::7";
  v6["dst"] = "2001:db8::20";
  out = Render("show drops", Reply(true, json::array({v6}), 1));
  EXPECT_TRUE(Has(out, "[2001:db8::7]:40000"));
}

TEST_F(ShowDropsTest, FlagsAnOlderBundleDidNotRecordAreNotInvented) {
  auto ev = Event(0, "drop", 2);
  ev["tcp_flags"] = nullptr;
  auto out = Render("show drops", Reply(true, json::array({ev}), 1));
  EXPECT_FALSE(Has(out, "syn"));
  EXPECT_TRUE(Has(out, "203.0.113.7:40000"));
}

TEST_F(ShowDropsTest, OnlyTheLastScreenfulIsShownAndThatIsSaid) {
  json events = json::array();
  for (int i = 0; i < 60; ++i) {
    auto ev = Event(i, "", 0);
    ev["dst_port"] = 1000 + i;
    events.push_back(ev);
  }
  auto out = Render("show drops", Reply(true, events, 60));
  EXPECT_FALSE(Has(out, "192.0.2.10:1009"));
  EXPECT_TRUE(Has(out, "192.0.2.10:1010"));
  EXPECT_TRUE(Has(out, "192.0.2.10:1059"));
  EXPECT_TRUE(Has(out, "the last 50 of 60"));
}

TEST_F(ShowDropsTest, ZonesShowWhatEachAllowedAndDropped) {
  auto out = Render("show zones", json::array({
      Zone("wan", Counted(1200, 1'500'000, 34, 2040)),
      Zone("lan", Counted(5, 300, 0, 0))}));
  EXPECT_TRUE(Has(out, "ALLOWED"));
  EXPECT_TRUE(Has(out, "DROPPED"));
  EXPECT_TRUE(Has(out, "1200 ("));
  EXPECT_TRUE(Has(out, "34 ("));
}

TEST_F(ShowDropsTest, AZoneThatDoesNotCountIsNotAZoneThatSawNothing) {
  // wan counts and saw nothing; lan does not count. `0` against `-`.
  auto out = Render("show zones", json::array({
      Zone("wan", Counted(0, 0, 0, 0)),
      Zone("lan", {{"enabled", false}})}));
  const auto wan = out.find("wan0");
  const auto lan = out.find("lan0");
  ASSERT_NE(wan, std::string::npos);
  ASSERT_NE(lan, std::string::npos);
  const auto wan_line = out.substr(wan, out.find('\n', wan) - wan);
  const auto lan_line = out.substr(lan, out.find('\n', lan) - lan);
  EXPECT_TRUE(Has(wan_line, "0 ("));
  EXPECT_FALSE(Has(lan_line, "0 ("));
  EXPECT_TRUE(Has(lan_line, "-"));
}

TEST_F(ShowDropsTest, ABoxThatCountsNothingSeesTheTableItAlwaysSaw) {
  // No zone counts (and an older fd sends no `stats` at all): no
  // columns of dashes.
  auto none = Render("show zones", json::array({
      Zone("wan", {{"enabled", false}})}));
  EXPECT_FALSE(Has(none, "ALLOWED"));
  json old = Zone("wan", json::object());
  old.erase("stats");
  old.erase("drop_events");
  auto older = Render("show zones", json::array({old}));
  EXPECT_FALSE(Has(older, "ALLOWED"));
  EXPECT_TRUE(Has(older, "wan0"));
}

}  // namespace
