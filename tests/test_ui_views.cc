/// @file test_ui_views.cc
/// @brief The web UI's judgement about fd's answers.
///
/// The defect these tests exist to prevent has shipped on this surface
/// once already, and it was invisible for months: `/counters` rendered
/// "no counters active" on every box ever deployed, including boxes
/// whose counters were moving, because the page drew its empty case
/// for a question it had never managed to ask. Nothing could catch it,
/// because the decision lived inside a Crow handler and there was
/// nothing to call.
///
/// So the rule under test throughout is: the FOUR kinds of empty stay
/// four, all the way into what the page renders. A test that cannot
/// tell "zero" from "could not ask" is the defect, not the check.

#include <string>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/views.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

auto Ok(json body) -> FdAnswer {
  FdAnswer a;
  a.ok = true;
  a.body = std::move(body);
  return a;
}

auto Failed(std::string why) -> FdAnswer {
  FdAnswer a;
  a.ok = false;
  a.error = std::move(why);
  return a;
}

/// One zone as fd puts it on the wire for opcode 12.
auto Zone(const std::string& name, const std::string& availability,
          json counters = json::array(),
          const std::string& detail = "") -> json {
  return {
      {"zone", name},
      {"availability", availability},
      {"detail", detail},
      {"map_slots", 64},
      {"counters", std::move(counters)},
  };
}

auto Counter(const std::string& name, uint32_t slot, bool read,
             uint64_t packets) -> json {
  return {{"name", name},
          {"slot", slot},
          {"read", read},
          {"packets", packets}};
}

// -- CountersView ----------------------------------------------------

TEST(CountersView, FdDownIsNotATableWithNoCountersInIt) {
  auto v = CountersView(Failed("fd is not answering"));
  EXPECT_FALSE(v["answered"].get<bool>());
  EXPECT_NE(v["unavailable"].get<std::string>().find(
                "fd is not answering"),
            std::string::npos);
  EXPECT_EQ(v["zones"].size(), 0u);
}

TEST(CountersView, APayloadWithNoZonesIsVersionSkewNotZeroCounters) {
  // An `fd` that predates opcode 12, or one whose reply shape drifted.
  // Rendering this as "no counters" is precisely the removed page's
  // failure: an answer that never arrived, drawn as a fact.
  auto v = CountersView(Ok(json{{"ok", true}}));
  EXPECT_FALSE(v["answered"].get<bool>());
  EXPECT_NE(v["unavailable"].get<std::string>().find("no zones"),
            std::string::npos);
}

TEST(CountersView, ZeroAndUnreadableAreDifferentOnThePage) {
  auto v = CountersView(Ok(json{
      {"zones", json::array({Zone("edge", "read",
                                  json::array({
                                      Counter("quiet_rule", 0, true, 0),
                                      Counter("broken", 1, false, 0),
                                  }))})}}));
  ASSERT_TRUE(v["answered"].get<bool>());
  const auto& rows = v["zones"][0]["rows"];
  ASSERT_EQ(rows.size(), 2u);
  EXPECT_EQ(rows[0]["value"].get<std::string>(), "0");
  EXPECT_EQ(rows[1]["value"].get<std::string>(), "unreadable");
  EXPECT_NE(rows[0]["value"].get<std::string>(),
            rows[1]["value"].get<std::string>());
  EXPECT_NE(rows[0]["value_semantic"].get<std::string>(),
            rows[1]["value_semantic"].get<std::string>());
}

TEST(CountersView, NamesTravelWithTheirOwnValues) {
  // The kGetRules defect in its UI form: pair by position and every
  // number is attributed to the wrong rule and looks entirely
  // plausible. The names are on the wire beside the values, and this
  // asserts the page keeps them together.
  auto v = CountersView(Ok(json{
      {"zones", json::array({Zone("edge", "read",
                                  json::array({
                                      Counter("edge_probe", 0, true, 7),
                                      Counter("edge_never", 1, true, 0),
                                  }))})}}));
  const auto& rows = v["zones"][0]["rows"];
  ASSERT_EQ(rows.size(), 2u);
  EXPECT_EQ(rows[0]["name"].get<std::string>(), "edge_probe");
  EXPECT_EQ(rows[0]["value"].get<std::string>(), "7");
  EXPECT_EQ(rows[1]["name"].get<std::string>(), "edge_never");
  EXPECT_EQ(rows[1]["value"].get<std::string>(), "0");
}

TEST(CountersView, EveryAvailabilityRendersAsItsOwnWord) {
  json zones = json::array({
      Zone("a", "read", json::array({Counter("c", 0, true, 1)})),
      Zone("b", "none_declared"),
      Zone("c", "table_unreadable"),
      Zone("d", "map_missing"),
      Zone("e", "bound_unreadable"),
      Zone("f", "table_map_mismatch"),
      Zone("g", "a_state_this_build_has_never_heard_of"),
  });
  auto v = CountersView(Ok(json{{"zones", zones}}));
  ASSERT_EQ(v["zones"].size(), 7u);
  std::vector<std::string> words;
  for (const auto& z : v["zones"]) {
    auto w = z["state_word"].get<std::string>();
    EXPECT_FALSE(w.empty());
    for (const auto& seen : words) {
      EXPECT_NE(w, seen)
          << "two availabilities render as the same word: " << w;
    }
    words.push_back(w);
  }
  // And the words are the CLI's words, character for character. An
  // operator who reads "names unknown" in the terminal must not find
  // the same zone described some other way on the screen.
  EXPECT_EQ(v["zones"][1]["state_word"].get<std::string>(),
            "no count statements");
  EXPECT_EQ(v["zones"][2]["state_word"].get<std::string>(),
            "names unknown");
  EXPECT_EQ(v["zones"][3]["state_word"].get<std::string>(),
            "no counter map");
  EXPECT_EQ(v["zones"][4]["state_word"].get<std::string>(),
            "size unknown");
  EXPECT_EQ(v["zones"][5]["state_word"].get<std::string>(),
            "stale table");
  EXPECT_EQ(v["zones"][6]["state_word"].get<std::string>(),
            "unknown state");
}

TEST(CountersView, NoneDeclaredAndUnreadableAreNotTheSameEmpty) {
  auto v = CountersView(Ok(json{
      {"zones", json::array({Zone("quiet", "none_declared"),
                             Zone("blind", "table_unreadable",
                                  json::array(),
                                  "removed the generated C")})}}));
  const auto& quiet = v["zones"][0];
  const auto& blind = v["zones"][1];
  EXPECT_NE(quiet["state_word"].get<std::string>(),
            blind["state_word"].get<std::string>());
  // One is a fact about the policy and one is a fault on the box, and
  // the page has to be able to show that difference at a glance.
  EXPECT_NE(quiet["state_semantic"].get<std::string>(),
            blind["state_semantic"].get<std::string>());
  EXPECT_EQ(blind["state_semantic"].get<std::string>(), "bad");
}

TEST(CountersView, AZoneThatCouldNotBeReadStillOccupiesARow) {
  auto v = CountersView(Ok(json{
      {"zones",
       json::array({Zone("edge", "read",
                         json::array({Counter("hits", 0, true, 3)})),
                    Zone("blind", "table_unreadable")})}}));
  ASSERT_EQ(v["zones"].size(), 2u);
  EXPECT_TRUE(v["zones"][0]["has_rows"].get<bool>());
  EXPECT_FALSE(v["zones"][1]["has_rows"].get<bool>());
  EXPECT_EQ(v["zones"][1]["zone"].get<std::string>(), "blind");
}

TEST(CountersView, ReadWithNothingInItSaysSoRatherThanDrawingABlank) {
  auto v = CountersView(
      Ok(json{{"zones", json::array({Zone("edge", "read")})}}));
  EXPECT_EQ(v["zones"][0]["state_word"].get<std::string>(),
            "read, but no counters returned");
  EXPECT_EQ(v["zones"][0]["state_semantic"].get<std::string>(), "bad");
}

TEST(CountersView, FdsOwnDetailReachesThePage) {
  auto v = CountersView(Ok(json{
      {"zones", json::array({Zone("edge", "table_map_mismatch",
                                  json::array(),
                                  "edge.bpf.c names 'x' at slot 99")})}}));
  ASSERT_EQ(v["notes"].size(), 1u);
  EXPECT_NE(v["notes"][0].get<std::string>().find("slot 99"),
            std::string::npos);
  EXPECT_NE(v["notes"][0].get<std::string>().find("edge"),
            std::string::npos);
}

TEST(CountersView, NoZoneProgramsIsItsOwnSentence) {
  auto v = CountersView(Ok(json{{"zones", json::array()}}));
  EXPECT_TRUE(v["answered"].get<bool>());
  EXPECT_EQ(v["zone_count"].get<size_t>(), 0u);
  EXPECT_FALSE(v["empty_text"].get<std::string>().empty());
}

// -- CountersSummary (the dashboard row) -----------------------------

TEST(CountersSummary, AnUnreachableDaemonIsNotZeroCounters) {
  auto s = CountersSummary(Failed("connection refused"));
  EXPECT_FALSE(s["known"].get<bool>());
  EXPECT_EQ(s["semantic"].get<std::string>(), "bad");
  EXPECT_NE(s["text"].get<std::string>().find("connection refused"),
            std::string::npos);
}

TEST(CountersSummary, ItCountsWhatWasRead) {
  auto s = CountersSummary(Ok(json{
      {"zones",
       json::array({Zone("edge", "read",
                         json::array({Counter("a", 0, true, 1),
                                      Counter("b", 1, true, 0)})),
                    Zone("quiet", "none_declared")})}}));
  EXPECT_TRUE(s["known"].get<bool>());
  EXPECT_NE(s["text"].get<std::string>().find("2 named"),
            std::string::npos);
  EXPECT_EQ(s["semantic"].get<std::string>(), "good");
}

TEST(CountersSummary, AnUnreadableZoneIsNamedAndNotAveragedAway) {
  // The failure this row must not have: a box whose only counted zone
  // went unreadable reading as a box that simply counts nothing.
  auto s = CountersSummary(Ok(json{
      {"zones", json::array({Zone("edge", "table_unreadable"),
                             Zone("quiet", "none_declared")})}}));
  EXPECT_EQ(s["semantic"].get<std::string>(), "bad");
  EXPECT_NE(s["text"].get<std::string>().find("edge"),
            std::string::npos);
  EXPECT_NE(s["text"].get<std::string>().find("unreadable"),
            std::string::npos);
}

TEST(CountersSummary, APolicyThatDeclaresNothingIsNotAFault) {
  auto s = CountersSummary(
      Ok(json{{"zones", json::array({Zone("quiet", "none_declared")})}}));
  EXPECT_EQ(s["semantic"].get<std::string>(), "info");
}

// -- PolicyView ------------------------------------------------------

auto ZoneTopology(const std::string& name) -> json {
  return {
      {"zone", name},
      {"interfaces", json::array({name + "0"})},
      {"attached", json::array({name + "0"})},
      {"attached_count", 1},
      {"xdp_mode", "native"},
      {"redirects_to", json::array()},
      {"masquerades", false},
  };
}

TEST(PolicyView, AnUnreachableDaemonIsNotAPolicyWithNoZones) {
  auto v = PolicyView(Failed("fd is not answering"),
                      Ok(json{{"zones", json::array()}}));
  EXPECT_FALSE(v["answered"].get<bool>());
  EXPECT_NE(v["unavailable"].get<std::string>().find(
                "fd is not answering"),
            std::string::npos);
  EXPECT_EQ(v["zones"].size(), 0u);
}

TEST(PolicyView, ZeroZonesLoadedIsSaidOutLoud) {
  auto v = PolicyView(Ok(json::array()),
                      Ok(json{{"zones", json::array()}}));
  EXPECT_TRUE(v["answered"].get<bool>());
  EXPECT_NE(v["empty_text"].get<std::string>().find("packet path"),
            std::string::npos);
}

TEST(PolicyView, EachZoneShowsTheCountersItsLoadedPolicyDeclares) {
  auto v = PolicyView(
      Ok(json::array({ZoneTopology("edge")})),
      Ok(json{{"zones",
               json::array({Zone("edge", "read",
                                 json::array({
                                     Counter("edge_probe", 0, true, 7),
                                     Counter("edge_never", 1, true, 0),
                                 }))})}}));
  ASSERT_EQ(v["zones"].size(), 1u);
  EXPECT_EQ(v["zones"][0]["counts_str"].get<std::string>(),
            "edge_probe, edge_never");
}

TEST(PolicyView, UnreadableCountsDoNotReadAsNoCounts) {
  auto declared_none = PolicyView(
      Ok(json::array({ZoneTopology("quiet")})),
      Ok(json{{"zones", json::array({Zone("quiet", "none_declared")})}}));
  auto unreadable = PolicyView(
      Ok(json::array({ZoneTopology("quiet")})),
      Ok(json{
          {"zones", json::array({Zone("quiet", "table_unreadable")})}}));
  EXPECT_NE(declared_none["zones"][0]["counts_str"].get<std::string>(),
            unreadable["zones"][0]["counts_str"].get<std::string>());
  EXPECT_EQ(unreadable["zones"][0]["counts_semantic"].get<std::string>(),
            "bad");
}

TEST(PolicyView, AZoneTheCounterAnswerDoesNotMentionIsAFinding) {
  // Two answers from one daemon disagreeing about which zones are
  // loaded is a fault, not a zone that counts nothing.
  auto v = PolicyView(Ok(json::array({ZoneTopology("edge")})),
                      Ok(json{{"zones", json::array()}}));
  EXPECT_EQ(v["zones"][0]["counts_str"].get<std::string>(),
            "not reported by fd");
  EXPECT_EQ(v["zones"][0]["counts_semantic"].get<std::string>(), "bad");
}

TEST(PolicyView, ACounterQueryThatFailedDoesNotBlankTheColumn) {
  auto v = PolicyView(Ok(json::array({ZoneTopology("edge")})),
                      Failed("fd is not answering"));
  EXPECT_TRUE(v["answered"].get<bool>());
  EXPECT_EQ(v["zones"][0]["counts_str"].get<std::string>(),
            "cannot read from fd");
  EXPECT_EQ(v["zones"][0]["counts_semantic"].get<std::string>(), "bad");
}

TEST(PolicyView, TopologyIsCarriedThroughFromTheDaemon) {
  auto topo = ZoneTopology("edge");
  topo["masquerades"] = true;
  topo["redirects_to"] = json::array({"lan"});
  topo["attached"] = json::array();
  topo["attached_count"] = 0;
  auto v = PolicyView(Ok(json::array({topo})),
                      Ok(json{{"zones", json::array()}}));
  EXPECT_EQ(v["zones"][0]["masq_str"].get<std::string>(), "yes");
  EXPECT_EQ(v["zones"][0]["redirects_str"].get<std::string>(), "lan");
  // A zone attached to nothing is the state this whole column exists
  // for; it must not read as a healthy zone.
  EXPECT_EQ(v["zones"][0]["attached_str"].get<std::string>(), "(none)");
  EXPECT_EQ(v["zones"][0]["attach_semantic"].get<std::string>(), "warn");
}

// -- PolicyFeatures --------------------------------------------------

TEST(PolicyFeatures, AnUnreachableDaemonAnswersNeitherQuestion) {
  auto f = PolicyFeatures(Failed("fd is not answering"));
  ASSERT_EQ(f.size(), 2u);
  for (const auto& row : f) {
    EXPECT_EQ(row["semantic"].get<std::string>(), "bad");
    EXPECT_NE(row["value"].get<std::string>().find("fd is not "
                                                   "answering"),
              std::string::npos);
  }
}

/// One `egress` section in the shape fd really sends it.
///
/// `attached` is a COUNT — `EgressMgr::AttachedNow()`, a live query of
/// the kernel — and `interfaces` is the name list. Reading `attached`
/// as a list is not a harmless mistake: it comes back empty, and this
/// page then tells the operator that the tracker his policy needs is
/// on no interface at all. It did exactly that on deb-03, on a box
/// whose `fctl status` said `"attached":2`.
auto Egress(bool declared, bool predates, size_t attached,
            json interfaces) -> FdAnswer {
  return Ok(json{
      {"conntrack",
       {{"enabled", true}, {"entries", 1}, {"timeout_s", 60}}},
      {"egress",
       {{"tracker_declared", declared},
        {"bundle_predates_tracker", predates},
        {"attached", attached},
        {"interfaces", std::move(interfaces)}}}});
}

TEST(PolicyFeatures, TheEgressStatesAreFiveDifferentSentences) {
  auto both = json::array({"eth0", "eth1"});
  auto tracked = PolicyFeatures(Egress(true, false, 2, both))[1];
  auto partly = PolicyFeatures(Egress(true, false, 1, both))[1];
  auto detached = PolicyFeatures(Egress(true, false, 0, both))[1];
  auto old_bundle = PolicyFeatures(
      Egress(false, true, 0, json::array()))[1];
  auto not_needed = PolicyFeatures(
      Egress(false, false, 0, json::array()))[1];
  std::vector<std::string> values{
      tracked["value"].get<std::string>(),
      partly["value"].get<std::string>(),
      detached["value"].get<std::string>(),
      old_bundle["value"].get<std::string>(),
      not_needed["value"].get<std::string>()};
  for (size_t i = 0; i < values.size(); i++) {
    for (size_t k = i + 1; k < values.size(); k++) {
      EXPECT_NE(values[i], values[k]);
    }
  }
  EXPECT_EQ(tracked["semantic"].get<std::string>(), "good");
  EXPECT_NE(tracked["value"].get<std::string>().find("eth0"),
            std::string::npos);
  // A policy that reads conntrack on a bundle with no egress hook is
  // the box whose own DNS replies read as NEW.
  EXPECT_EQ(old_bundle["semantic"].get<std::string>(), "bad");
  EXPECT_EQ(detached["semantic"].get<std::string>(), "bad");
  EXPECT_EQ(partly["semantic"].get<std::string>(), "bad");
  EXPECT_EQ(not_needed["semantic"].get<std::string>(), "info");
}

TEST(PolicyFeatures, AnAttachedTrackerIsNotReportedAsMissing) {
  // The regression, pinned in the daemon's own words: this is the
  // `egress` object `fctl status` printed on deb-03 while the tracker
  // was attached to both interfaces, and the page said "DECLARED AND
  // NOT ATTACHED".
  auto status = Ok(json::parse(R"({
    "conntrack": {"enabled": true, "entries": 0, "timeout_s": 300},
    "egress": {"attached": 2, "bundle_predates_tracker": false,
               "enabled": true, "interfaces": ["fwan0", "flan0"],
               "tracker_declared": true, "seen": 3, "tracked": 0}
  })"));
  auto row = PolicyFeatures(status)[1];
  EXPECT_EQ(row["semantic"].get<std::string>(), "good");
  EXPECT_EQ(row["value"].get<std::string>(),
            "tracked on fwan0, flan0");
}

TEST(PolicyFeatures, AnEgressSectionOfTheWrongShapeDoesNotThrow) {
  // A daemon a version away must not take the page down, and must not
  // be answered with a confident sentence either.
  auto status = Ok(json{
      {"conntrack", {{"enabled", false}}},
      {"egress", {{"tracker_declared", true},
                  {"attached", json::array({"eth0"})},
                  {"interfaces", "eth0"}}}});
  auto rows = PolicyFeatures(status);
  ASSERT_EQ(rows.size(), 2u);
  EXPECT_EQ(rows[1]["semantic"].get<std::string>(), "bad");
}

TEST(PolicyFeatures, ConntrackReportsWhatTheDaemonMeasured) {
  auto f = PolicyFeatures(Ok(json{
      {"conntrack",
       {{"enabled", true}, {"entries", 12}, {"timeout_s", 30}}},
      {"egress", {{"tracker_declared", false},
                  {"bundle_predates_tracker", false},
                  {"attached", json::array()}}}}));
  EXPECT_NE(f[0]["value"].get<std::string>().find("12"),
            std::string::npos);
  EXPECT_NE(f[0]["value"].get<std::string>().find("30"),
            std::string::npos);
}

// -- the loaded policy's rules (opcode 13) ---------------------------

/// fd's opcode-13 reply for one zone.
auto RulesBody(const std::string& zone, const std::string& avail,
               json rules, json def = nullptr,
               const std::string& detail = "",
               bool source_known = true) -> json {
  json src = {{"known", source_known}};
  if (source_known) {
    src["name"] = "office.fw";
    src["path"] = "/etc/f/office.fw";
    src["sha256"] = std::string(64, 'a');
    src["bytes"] = 42;
  }
  return {{"zones", json::array({json{
               {"zone", zone},
               {"availability", avail},
               {"detail", detail},
               {"rules", std::move(rules)},
               {"default", std::move(def)},
               {"stage_boundaries", json::array()}}})},
          {"source", std::move(src)}};
}

auto RuleJson(const std::string& action, const std::string& match,
              bool guarded, bool renderable = true) -> json {
  return {{"log_rule_index", 0},   {"line", 5},
          {"action", action},      {"match", match},
          {"text", ""},            {"rate_limit", ""},
          {"guarded", guarded},    {"terminal", true},
          {"renderable", renderable}};
}

TEST(PolicyRulesViewTest, ADeadDaemonIsNotAPolicyWithNoRules) {
  auto v = PolicyRulesView(Failed("fd is not running"));
  EXPECT_FALSE(v["answered"].get<bool>());
  EXPECT_NE(v["unavailable"].get<std::string>().find(
                "fd is not running"),
            std::string::npos);
  EXPECT_TRUE(v["zones"].empty());
}

TEST(PolicyRulesViewTest, AnOldDaemonsUnknownCommandIsAVersionSkew) {
  // fd predating opcode 13 answers `unknown command`, which AskDaemon
  // turns into an error. A page must say so rather than draw a
  // firewall with no rules in it.
  auto v = PolicyRulesView(Failed("unknown command"));
  EXPECT_FALSE(v["answered"].get<bool>());
  EXPECT_NE(v["unavailable"].get<std::string>().find(
                "unknown command"),
            std::string::npos);
}

TEST(PolicyRulesViewTest, AWrongShapedReplyIsReportedNotRendered) {
  auto v = PolicyRulesView(Ok(json::array()));
  EXPECT_FALSE(v["answered"].get<bool>());
  EXPECT_NE(v["unavailable"].get<std::string>().find("same build"),
            std::string::npos);
}

TEST(PolicyRulesViewTest, RulesArriveInOrderWithTheirMatches) {
  auto v = PolicyRulesView(Ok(RulesBody(
      "edge", "listed",
      json::array({RuleJson("drop", "pkt.dst_port == 22", true),
                   RuleJson("allow", "", false)}))));
  ASSERT_TRUE(v["answered"].get<bool>());
  ASSERT_EQ(v["zones"].size(), 1u);
  const auto& rows = v["zones"][0]["rows"];
  ASSERT_EQ(rows.size(), 2u);
  EXPECT_EQ(rows[0]["action"], "drop");
  EXPECT_EQ(rows[0]["match"], "pkt.dst_port == 22");
  // An unguarded action runs on every packet that reaches it. That is
  // a word, not a blank cell.
  EXPECT_EQ(rows[1]["match"], "every packet, stops here");
  EXPECT_EQ(v["rule_count"], 2u);
}

TEST(PolicyRulesViewTest, AnUnguardedCountIsNotWarnedLikeAnUnguardedDrop) {
  // A `count` with no guard runs on every packet and FALLS THROUGH.
  // Marking it the way an unguarded `drop` is marked would put a red
  // flag beside the one statement in the block that is harmless, and
  // an operator who learns to ignore that column loses the flag that
  // matters.
  auto rule = RuleJson("count edge_seen", "", false);
  rule["terminal"] = false;
  auto v = PolicyRulesView(Ok(RulesBody(
      "edge", "listed", json::array({rule}))));
  const auto& row = v["zones"][0]["rows"][0];
  EXPECT_EQ(row["match"], "every packet, falls through");
  EXPECT_NE(row["match_semantic"], "warn");
}

TEST(PolicyRulesViewTest, AnUnrenderableGuardIsNotAnUnguardedRule) {
  auto v = PolicyRulesView(Ok(RulesBody(
      "edge", "listed",
      json::array({RuleJson("drop", "", true, false)}))));
  const auto& row = v["zones"][0]["rows"][0];
  EXPECT_NE(row["match"], "every packet");
  EXPECT_NE(row["match"].get<std::string>().find("cannot render"),
            std::string::npos);
}

TEST(PolicyRulesViewTest, EveryZoneKeepsItsPlaceWhateverItsState) {
  for (const auto* avail : {"listed", "none_declared",
                            "function_form", "not_emitted",
                            "something_new"}) {
    auto v = PolicyRulesView(
        Ok(RulesBody("edge", avail, json::array())));
    ASSERT_EQ(v["zones"].size(), 1u) << avail;
    EXPECT_EQ(v["zones"][0]["zone"], "edge") << avail;
  }
}

TEST(PolicyRulesViewTest, TheFiveStatesGetFiveDifferentWords) {
  std::vector<std::string> words;
  for (const auto* avail : {"listed", "none_declared",
                            "function_form", "not_emitted",
                            "something_new"}) {
    auto v = PolicyRulesView(
        Ok(RulesBody("edge", avail, json::array())));
    words.push_back(v["zones"][0]["state_word"].get<std::string>());
  }
  for (size_t i = 0; i < words.size(); ++i) {
    for (size_t j = i + 1; j < words.size(); ++j) {
      EXPECT_NE(words[i], words[j])
          << "two rule states spell the same on the page";
    }
  }
}

TEST(PolicyRulesViewTest, ABundleWithNoRuleMetadataIsNotAnEmptyOne) {
  auto old = PolicyRulesView(
      Ok(RulesBody("edge", "not_emitted", json::array())));
  auto empty = PolicyRulesView(
      Ok(RulesBody("edge", "none_declared", json::array())));
  EXPECT_NE(old["zones"][0]["state_word"],
            empty["zones"][0]["state_word"]);
  // And they are not both benign: a bundle nobody can read the rules
  // of is a finding; a policy that is only a default action is not.
  EXPECT_NE(old["zones"][0]["state_semantic"],
            empty["zones"][0]["state_semantic"]);
}

TEST(PolicyRulesViewTest, AnUnstatedDefaultIsMarkedAsAFallThrough) {
  auto v = PolicyRulesView(Ok(RulesBody(
      "edge", "listed", json::array({RuleJson("drop", "x", true)}),
      json{{"action", "allow"}, {"line", 0}, {"stated", false}})));
  const auto& d = v["zones"][0]["default"];
  ASSERT_FALSE(d.is_null());
  EXPECT_NE(d["text"].get<std::string>().find("falls through"),
            std::string::npos);
  EXPECT_EQ(d["semantic"], "warn");
}

TEST(PolicyRulesViewTest, TheSourceIdentityIsCarriedOrSaidToBeAbsent) {
  auto known = PolicyRulesView(
      Ok(RulesBody("edge", "listed", json::array())));
  EXPECT_TRUE(known["source"]["known"].get<bool>());
  EXPECT_NE(known["source"]["text"].get<std::string>().find(
                "office.fw"),
            std::string::npos);

  auto unknown = PolicyRulesView(Ok(RulesBody(
      "edge", "listed", json::array(), nullptr, "", false)));
  EXPECT_FALSE(unknown["source"]["known"].get<bool>());
  EXPECT_NE(unknown["source"]["text"].get<std::string>().find(
                "records no policy source"),
            std::string::npos);
}

// -- the shared helpers the pages lean on ----------------------------

TEST(UnavailableTextTest, AnErrorNeverReadsAsAnEmptyTable) {
  FdAnswer down = Failed("no such file or directory");
  auto text = UnavailableText(down, "no active translations");
  EXPECT_NE(text, "no active translations");
  EXPECT_NE(text.find("no such file"), std::string::npos);
  EXPECT_EQ(UnavailableText(Ok(json::array()), "no translations"),
            "no translations");
}

TEST(JoinArrTest, NonStringsAreSkippedRatherThanThrowing) {
  // A daemon whose reply shape drifted must not take the page down.
  EXPECT_EQ(JoinArr(json::array({"a", 7, "b"})), "a, b");
  EXPECT_EQ(JoinArr(json("not an array")), "");
}

}  // namespace
TEST(ConntrackView, AHalfClosedConnectionIsStillALiveOne) {
  // fd names an entry by what its state bits say of the connection
  // (f::ConnStateLabel); one side's FIN leaves the other carrying
  // traffic, so it is drawn as the open connection it is.
  auto v = DecorateConntrack(json::array({
      {{"state", "established"}},
      {{"state", "half-closed"}},
      {{"state", "closed"}},
      {{"state", "reset"}},
  }));
  EXPECT_EQ(v[0]["state_semantic"], "good");
  EXPECT_EQ(v[1]["state_semantic"], "good");
  EXPECT_EQ(v[2]["state_semantic"], "warn");
  EXPECT_EQ(v[3]["state_semantic"], "warn");
}

TEST(DecorateZones, AZoneThatDoesNotCountSaysSoAndNeverZero) {
  const auto zones = DecorateZones(json::parse(R"([
    {"zone": "wan", "interfaces": ["eth0"], "attached": ["eth0"],
     "attached_count": 1, "xdp_mode": "native", "drop_events": 100,
     "stats": {"enabled": true,
               "allowed": {"packets": 1200, "bytes": 9000},
               "dropped": {"packets": 0, "bytes": 0}}},
    {"zone": "lan", "interfaces": ["lan0"], "attached": ["lan0"],
     "attached_count": 1, "xdp_mode": "native", "drop_events": 0,
     "stats": {"enabled": false}},
    {"zone": "old", "interfaces": [], "attached": []}
  ])"));
  EXPECT_EQ(zones[0]["allowed_str"], "1,200");
  EXPECT_EQ(zones[0]["allowed_n"], "1200");
  // Counting and none dropped is a zero that was measured.
  EXPECT_EQ(zones[0]["dropped_str"], "0");
  EXPECT_EQ(zones[0]["events_str"], "100/s at most");
  EXPECT_EQ(zones[1]["allowed_str"], "not counting");
  EXPECT_EQ(zones[1]["dropped_str"], "not counting");
  EXPECT_EQ(zones[1]["events_str"], "off");
  // An fd from before the counters: the same words, no zero.
  EXPECT_EQ(zones[2]["dropped_str"], "not counting");
  EXPECT_EQ(zones[2]["events_str"], "off");
}

auto Box(const std::string& yaml) -> ::f::sysconfig::FeatureSet {
  return ::f::sysconfig::ParseFeatures(yaml, "/etc/f/features.yaml");
}

TEST(GateRoute, AnApplianceServesEverything) {
  const ::f::sysconfig::FeatureSet all;
  for (const char* path :
       {"/policy/rules", "/policy/editor", "/policy/changes/7",
        "/policy/tables", "/network/review", "/", "/system"}) {
    EXPECT_FALSE(GateRoute(path, true, "", all).has_value()) << path;
  }
  EXPECT_FALSE(GateRoute("/network/edit", false, "vlan", all).has_value());
}

TEST(GateRoute, WithPolicyEditOffItsPagesAreNotFoundAndItsPostsRefused) {
  const auto box = Box("features:\n  policy-edit: off\n");
  for (const char* path :
       {"/policy/rules", "/policy/editor", "/policy/review",
        "/policy/changes", "/policy/changes/6b1725a2-533a06",
        "/policy/vocab.json", "/policy/rules/"}) {
    const auto no = GateRoute(path, true, "", box);
    ASSERT_TRUE(no.has_value()) << path;
    // A page that is off does not exist: the console's own 404.
    EXPECT_EQ(no->status, 404) << path;
    EXPECT_TRUE(no->page) << path;
  }
  for (const char* path :
       {"/policy/rules/edit", "/policy/apply", "/policy/confirm",
        "/policy/discard", "/policy/editor/save", "/network/zone",
        "/policy/tables/declare"}) {
    const auto no = GateRoute(path, false, "", box);
    ASSERT_TRUE(no.has_value()) << path;
    EXPECT_EQ(no->status, 403) << path;
    EXPECT_FALSE(no->page) << path;
    EXPECT_NE(no->why.find("features.yaml"), std::string::npos) << no->why;
  }
  // What is read stays, and so do a table's entries.
  for (const char* path : {"/policy", "/counters", "/policy/tables", "/"}) {
    EXPECT_FALSE(GateRoute(path, true, "", box).has_value()) << path;
  }
  EXPECT_FALSE(GateRoute("/policy/tables/entries", false, "", box));
}

TEST(GateRoute, AnOpOfARouteIsGatedByItsOwnFeature) {
  const auto box = Box("features:\n  vlans: off\n");
  EXPECT_TRUE(GateRoute("/network/edit", false, "vlan", box).has_value());
  EXPECT_FALSE(GateRoute("/network/edit", false, "address", box));
  EXPECT_FALSE(GateRoute("/network/edit", false, "zone", box));
  // A host firewall addresses no port and has no system candidate.
  const auto host = Box("profile: host\n");
  EXPECT_TRUE(GateRoute("/network/edit", false, "address", host));
  EXPECT_TRUE(GateRoute("/network/edit", false, "vlan", host));
  EXPECT_FALSE(GateRoute("/policy/rules", true, "", host));
  EXPECT_FALSE(GateRoute("/policy/tables", true, "", host));
}

TEST(GateRoute, AFeaturesFileThatIsWrongTurnsEverythingOff) {
  const auto broken = Box("profile: nonsense\n");
  EXPECT_TRUE(GateRoute("/policy/rules", true, "", broken).has_value());
  EXPECT_TRUE(GateRoute("/policy/tables", true, "", broken).has_value());
  // What only reads fd is not a feature and is still there.
  EXPECT_FALSE(GateRoute("/", true, "", broken).has_value());
  EXPECT_FALSE(GateRoute("/policy", true, "", broken).has_value());
}

TEST(ConsoleAllowJson, SaysWhatATemplateMayShow) {
  const auto all = ConsoleAllowJson(::f::sysconfig::FeatureSet());
  for (const auto& [k, v] : all.items()) EXPECT_TRUE(v.get<bool>()) << k;
  const auto host = ConsoleAllowJson(Box("profile: host\n"));
  EXPECT_TRUE(host["policy_edit"].get<bool>());
  EXPECT_TRUE(host["tables"].get<bool>());
  EXPECT_FALSE(host["address"].get<bool>());
  EXPECT_FALSE(host["vlan"].get<bool>());
  EXPECT_FALSE(host["mtu_hint"].get<bool>());
  // The terminal is the appliance's; a host firewall's console has none.
  EXPECT_FALSE(host["terminal"].get<bool>());
  EXPECT_FALSE(ConsoleAllowJson(Box("features:\n  web-terminal: off\n"))
                   ["terminal"].get<bool>());
  const auto ro = ConsoleAllowJson(Box("features:\n  policy-edit: off\n"));
  EXPECT_FALSE(ro["policy_edit"].get<bool>());
  // Declaring a table is a policy edit; its entries are not.
  EXPECT_FALSE(ro["declare"].get<bool>());
  EXPECT_TRUE(ro["tables"].get<bool>());
}

TEST(RuleCells, ARuleTheFormHoldsIsItsPartsAndOneLine) {
  const auto cells = RuleCells(json::parse(R"({
    "editable": true,
    "rule": {"action": "allow", "proto": "tcp", "src_kind": "any",
             "src": "", "dst_kind": "any", "dst": "", "ports": "443",
             "limit": ""}})"));
  EXPECT_EQ(cells["c_proto"], "tcp");
  EXPECT_EQ(cells["c_src"], "any");
  EXPECT_EQ(cells["c_dst"], "any");
  EXPECT_EQ(cells["c_port"], ":443");
  EXPECT_EQ(cells["c_limit"], "");
  EXPECT_EQ(cells["summary"], "tcp  any \u2192 any :443");
}

TEST(RuleCells, ATableALimitAndALongNameAreSaidInFull) {
  const std::string name = "banned_for_touching_the_telemetry_ports_twice";
  const auto cells = RuleCells(
      {{"editable", true},
       {"rule",
        {{"proto", "any"}, {"src_kind", "table"}, {"src", name},
         {"dst_kind", "address"}, {"dst", "2001:db8:aaaa:bbbb::/64"},
         {"ports", ""}, {"limit", "200"}}}});
  EXPECT_EQ(cells["c_src"], "table " + name);
  EXPECT_EQ(cells["c_dst"], "2001:db8:aaaa:bbbb::/64");
  EXPECT_EQ(cells["c_port"], "any");
  EXPECT_EQ(cells["c_limit"], "200/s per source");
  // Nothing is cut and no port is invented.
  EXPECT_EQ(cells["summary"],
            "any  table " + name +
                " \u2192 2001:db8:aaaa:bbbb::/64, above 200/s per source");
}

TEST(RuleCells, AStatementTheFormDoesNotHoldHasNoParts) {
  const auto cells = RuleCells(
      {{"editable", false}, {"text", "remember pkt.src_ip in banned"},
       {"rule", json::object()}});
  for (const auto* k : {"c_proto", "c_src", "c_dst", "c_port", "c_limit",
                        "summary"}) {
    EXPECT_EQ(cells[k], "") << k;
  }
  // A row with no rule at all does not throw.
  EXPECT_EQ(RuleCells(json::object())["summary"], "");
}

TEST(ZoneOption, SaysPortsRulesAndWhatTheZoneDropsNow) {
  const auto o = ZoneOption(
      "wan", {"eth0", "eth1", "eth2", "eth3"}, 7,
      {{"dropped", "12"}, {"allowed", "340"}, {"dropping", true}});
  EXPECT_EQ(o["value"], "wan");
  EXPECT_EQ(o["sub"], "eth0, eth1 +2");
  // Every port finds its zone, not only the two that are shown.
  EXPECT_EQ(o["keys"], "eth0 eth1 eth2 eth3");
  EXPECT_EQ(o["count"], "7 rules");
  EXPECT_EQ(o["state"], "bad");
  EXPECT_EQ(o["note"], "\u221212/s");
  EXPECT_EQ(o["note_state"], "bad");
}

TEST(ZoneOption, AZoneThatDoesNotCountHasNoRateAndNeverAZero) {
  const auto o = ZoneOption("lan", {"lan0"}, 1, nullptr);
  EXPECT_EQ(o["count"], "1 rule");
  EXPECT_EQ(o["state"], "");
  EXPECT_FALSE(o.contains("note"));
  // Counting and dropping nothing is a zero that was measured.
  const auto quiet = ZoneOption(
      "dmz", {}, 0, {{"dropped", "0"}, {"dropping", false}});
  // A zero has no sign: "0/s", never "\u22120/s".
  EXPECT_EQ(quiet["note"], "0/s");
  EXPECT_EQ(quiet["note_state"], "");
  EXPECT_EQ(quiet["sub"], "");
}

TEST(DroppedNote, AMinusOnlyBeforeSomethingDropped) {
  EXPECT_EQ(DroppedNote("12"), "\u221212/s");
  EXPECT_EQ(DroppedNote("0.4"), "\u22120.4/s");
  EXPECT_EQ(DroppedNote("1.2k"), "\u22121.2k/s");
  EXPECT_EQ(DroppedNote("1\u2019000"), "\u22121\u2019000/s");
  // Zero, however the number format writes it, has no sign.
  EXPECT_EQ(DroppedNote("0"), "0/s");
  EXPECT_EQ(DroppedNote("0.0"), "0.0/s");
  EXPECT_EQ(DroppedNote("0.0"), "0.0/s");
  // Not measured yet: no sign on a number nobody has.
  EXPECT_EQ(DroppedNote("\u2026"), "\u2026/s");
  EXPECT_EQ(DroppedNote(""), "/s");
}

}  // namespace einheit::adapters::fw
