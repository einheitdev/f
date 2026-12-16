/// @file test_ui_pages.cc
/// @brief The counters and policy fragments, rendered.
///
/// `test_ui_views.cc` proves the view model keeps the four kinds of
/// empty apart. This proves the PAGE does — the two are different
/// claims, and the second is the one an operator sees. A template that
/// draws `none_declared`, `table_unreadable` and `table_map_mismatch`
/// as the same blank row would pass every test in the other file while
/// putting back exactly the screen this work exists to replace.
///
/// These render the real `.inja` files off disk with the real engine.

#include <filesystem>
#include <fstream>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/account_page.h"
#include "adapters/fw/backup_page.h"
#include "adapters/fw/console.h"
#include "adapters/fw/dhcp_page.h"
#include "adapters/fw/leases_page.h"
#include "adapters/fw/diagnostics.h"
#include "adapters/fw/tool_plans.h"
#include "adapters/fw/interfaces_view.h"
#include "adapters/fw/policy_builder.h"
#include "adapters/fw/policy_forwards.h"
#include "adapters/fw/policy_zones.h"
#include "adapters/fw/prefs.h"
#include "adapters/fw/services_page.h"
#include "adapters/fw/system_change.h"
#include "adapters/fw/views.h"
#include "einheit/ui/numbers.h"
#include "einheit/ui/render/template_engine.h"
#include "support/ui_console_fixture.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

auto Engine() -> ui::render::TemplateEngine {
  ui::render::TemplateEngineConfig cfg;
  cfg.search_paths = {FW_TEMPLATES_DIR};
  return ui::render::TemplateEngine(std::move(cfg));
}

auto RenderFragment(const std::string& name, const json& ctx)
    -> std::string {
  auto eng = Engine();
  auto r = eng.Render(name, ctx);
  EXPECT_TRUE(r.has_value())
      << "render failed: "
      << (r.has_value() ? std::string{} : r.error().message);
  return r.value_or(std::string{});
}

auto Ok(json body) -> FdAnswer {
  FdAnswer a;
  a.ok = true;
  a.body = std::move(body);
  return a;
}

auto Zone(const std::string& name, const std::string& availability,
          json counters = json::array()) -> json {
  return {{"zone", name},
          {"availability", availability},
          {"detail", ""},
          {"map_slots", 64},
          {"counters", std::move(counters)}};
}

auto Counter(const std::string& name, bool read, uint64_t packets)
    -> json {
  return {{"name", name},
          {"slot", 0},
          {"read", read},
          {"packets", packets}};
}

/// Render the counters fragment for one zone in one availability.
auto PageFor(const std::string& availability,
             json counters = json::array()) -> std::string {
  return RenderFragment(
      "fw/counters_table",
      CountersView(Ok(json{
          {"zones", json::array({Zone("edge", availability,
                                      std::move(counters))})}})));
}

TEST(CountersPage, TheFourKindsOfEmptyAreFourDifferentPages) {
  // The whole point of the availability type, carried to the last
  // place it can be lost. If any two of these render identically an
  // operator cannot tell a quiet firewall from a blind one.
  std::set<std::string> pages;
  for (const char* state :
       {"none_declared", "table_unreadable", "map_missing",
        "bound_unreadable", "table_map_mismatch"}) {
    auto html = PageFor(state);
    EXPECT_FALSE(html.empty());
    EXPECT_TRUE(pages.insert(html).second)
        << state << " renders identically to another state";
  }
  auto read = PageFor("read", json::array({Counter("hits", true, 3)}));
  EXPECT_TRUE(pages.insert(read).second);
}

TEST(CountersPage, EachStateWordSurvivesIntoTheHtml) {
  EXPECT_NE(PageFor("table_unreadable").find("names unknown"),
            std::string::npos);
  EXPECT_NE(PageFor("none_declared").find("no count statements"),
            std::string::npos);
  EXPECT_NE(PageFor("table_map_mismatch").find("stale table"),
            std::string::npos);
  EXPECT_NE(PageFor("map_missing").find("no counter map"),
            std::string::npos);
}

TEST(NumbersOnPages, EachIsWrittenTheReadersWayAndMarkedWithItsValue) {
  // Grouped by default, as the console always wrote a count.
  auto html = PageFor("read", json::array({Counter("ssh", true, 18691)}));
  EXPECT_NE(html.find("<span class=\"c-num\" data-n=\"18691\">18,691<"),
            std::string::npos)
      << html;
  {
    // The reader of the page chose compact, with dots between thousands.
    ui::numbers::ScopedFormat compact({.style = "compact", .group = "."});
    html = PageFor("read", json::array({Counter("ssh", true, 18691)}));
    EXPECT_NE(html.find("data-n=\"18691\">18,7k<"), std::string::npos)
        << html;
    const auto zones = RenderFragment(
        "fw/zones_table",
        {{"zones", DecorateZones(json::parse(R"([
            {"zone": "wan", "interfaces": ["eth0"], "attached": ["eth0"],
             "attached_count": 1, "xdp_mode": "native",
             "stats": {"enabled": true,
                       "allowed": {"packets": 1234567},
                       "dropped": {"packets": 999950}}}])"))},
         {"zones_empty", ""}});
    EXPECT_NE(zones.find("data-n=\"1234567\">1,2M<"), std::string::npos)
        << zones;
    EXPECT_NE(zones.find("data-n=\"999950\">1,0M<"), std::string::npos)
        << zones;
  }
  // Out of the scope, the default again.
  html = PageFor("read", json::array({Counter("ssh", true, 18691)}));
  EXPECT_NE(html.find(">18,691<"), std::string::npos);
}

TEST(CountersPage, AZoneThatCouldNotBeReadIsStillOnThePage) {
  auto html = PageFor("table_unreadable");
  EXPECT_NE(html.find("edge"), std::string::npos);
}

TEST(CountersPage, AnUnreadableSlotIsAWordAndAZeroIsANumber) {
  auto html = RenderFragment(
      "fw/counters_table",
      CountersView(Ok(json{
          {"zones",
           json::array({Zone("edge", "read",
                             json::array({Counter("quiet", true, 0),
                                          Counter("broken", false,
                                                  0)}))})}})));
  EXPECT_NE(html.find("unreadable"), std::string::npos);
  EXPECT_NE(html.find("quiet"), std::string::npos);
  // The zero row and the unreadable row are both drawn, and only one
  // of them carries a number.
  EXPECT_NE(html.find(">0<"), std::string::npos);
}

TEST(CountersPage, FdBeingDownIsNotAnEmptyTable) {
  FdAnswer down;
  down.error = "fd is not answering";
  auto html = RenderFragment("fw/counters_table", CountersView(down));
  EXPECT_NE(html.find("fd is not answering"), std::string::npos);
  EXPECT_EQ(html.find("<table"), std::string::npos);
  // And it does not read like a box with no counters on it.
  EXPECT_EQ(html.find("no count statements"), std::string::npos);
}

TEST(CountersPage, CountsLandUnderTheirOwnNames) {
  auto html = RenderFragment(
      "fw/counters_table",
      CountersView(Ok(json{
          {"zones",
           json::array({Zone("edge", "read",
                             json::array({Counter("edge_probe", true,
                                                  7),
                                          Counter("edge_never", true,
                                                  0)}))})}})));
  auto probe = html.find("edge_probe");
  auto never = html.find("edge_never");
  ASSERT_NE(probe, std::string::npos);
  ASSERT_NE(never, std::string::npos);
  // 7 appears after edge_probe and before edge_never: the value sits
  // in its own name's row. A page that paired them by position would
  // put the 7 in the other row and look entirely plausible.
  auto seven = html.find(">7<", probe);
  ASSERT_NE(seven, std::string::npos);
  EXPECT_LT(seven, never);
}

TEST(CountersPage, FdsDetailIsPrintedRatherThanSwallowed) {
  json zone = Zone("edge", "table_map_mismatch");
  zone["detail"] = "edge.bpf.c names 'x' at slot 99";
  auto html = RenderFragment(
      "fw/counters_table",
      CountersView(Ok(json{{"zones", json::array({zone})}})));
  EXPECT_NE(html.find("slot 99"), std::string::npos);
}

TEST(PolicyPage, ADeadDaemonIsNotAPolicyWithNoZones) {
  FdAnswer down;
  down.error = "fd is not answering";
  auto html = RenderFragment(
      "fw/policy_table",
      PolicyView(down, Ok(json{{"zones", json::array()}})));
  EXPECT_NE(html.find("fd is not answering"), std::string::npos);
  EXPECT_EQ(html.find("<table"), std::string::npos);
}

TEST(PolicyPage, ZonesAndTheirCountedNamesReachTheHtml) {
  json topo = {{"zone", "edge"},
               {"interfaces", json::array({"eth0"})},
               {"attached", json::array({"eth0"})},
               {"attached_count", 1},
               {"xdp_mode", "native"},
               {"redirects_to", json::array({"lan"})},
               {"masquerades", true}};
  auto html = RenderFragment(
      "fw/policy_table",
      PolicyView(Ok(json::array({topo})),
                 Ok(json{{"zones",
                          json::array({Zone("edge", "read",
                                            json::array({Counter(
                                                "edge_probe", true,
                                                7)}))})}})));
  EXPECT_NE(html.find("edge_probe"), std::string::npos);
  EXPECT_NE(html.find("native"), std::string::npos);
  EXPECT_NE(html.find("lan"), std::string::npos);
}

/// fd's opcode-13 reply for one zone with one guarded drop rule.
auto RulesBody(const std::string& zone, const std::string& avail,
               json rules, json def = nullptr) -> json {
  return {{"zones", json::array({json{
               {"zone", zone},
               {"availability", avail},
               {"detail", ""},
               {"rules", std::move(rules)},
               {"default", std::move(def)},
               {"stage_boundaries", json::array()}}})},
          {"source",
           {{"known", true},
            {"name", "office.fw"},
            {"path", "/etc/f/office.fw"},
            {"sha256", std::string(64, 'a')},
            {"bytes", 42}}}};
}

auto Rule(const std::string& action, const std::string& match,
          bool guarded) -> json {
  return {{"log_rule_index", 0}, {"line", 5},   {"action", action},
          {"match", match},      {"text", ""},  {"rate_limit", ""},
          {"guarded", guarded},  {"terminal", true},
          {"renderable", true}};
}

TEST(PolicyPage, TheRulesAreOnThePageNow) {
  // The card this replaces said the rules could not be shown, and it
  // was true: the bundle carried no rule metadata. It does now, and a
  // page that still explained the gap would be documenting a hole
  // that has been filled.
  auto html = RenderFragment(
      "fw/policy",
      json{{"answered", true},
           {"unavailable", ""},
           {"zone_count", 0},
           {"zones", json::array()},
           {"empty_text", "nothing loaded"},
           {"features", json::array()},
           {"rules",
            PolicyRulesView(Ok(RulesBody(
                "edge", "listed",
                json::array({Rule("drop",
                                  "pkt.proto == tcp and "
                                  "pkt.dst_port == 22",
                                  true)}),
                json{{"action", "drop"}, {"line", 9},
                     {"stated", true}})))}});
  EXPECT_NE(html.find("pkt.dst_port == 22"), std::string::npos);
  EXPECT_NE(html.find("edge"), std::string::npos);
  EXPECT_NE(html.find("default drop"), std::string::npos);
  // The digest of the text this policy was compiled from, on the page,
  // so it can be checked against the file without leaving the screen.
  EXPECT_NE(html.find("office.fw"), std::string::npos);
}

TEST(PolicyPage, TheFiveRuleStatesRenderAsFiveDifferentPages) {
  // The whole reason fd distinguishes them. A page that drew a bundle
  // with no rule metadata the same way as a policy with no rules would
  // show a working firewall as an empty one on every box upgraded
  // across this change.
  auto page = [](const std::string& avail) {
    return RenderFragment(
        "fw/policy_rules",
        json{{"rules", PolicyRulesView(Ok(RulesBody(
                           "edge", avail, json::array())))}});
  };
  std::vector<std::string> pages = {
      page("listed"), page("none_declared"), page("function_form"),
      page("not_emitted"), page("something_new")};
  for (size_t i = 0; i < pages.size(); ++i) {
    for (size_t j = i + 1; j < pages.size(); ++j) {
      EXPECT_NE(pages[i], pages[j])
          << "two rule states render identically";
    }
  }
}

TEST(PolicyPage, AnUnaskableDaemonIsNotAPolicyWithNoRules) {
  FdAnswer down;
  down.ok = false;
  down.error = "fd is not running";
  auto html = RenderFragment(
      "fw/policy_rules", json{{"rules", PolicyRulesView(down)}});
  EXPECT_NE(html.find("fd is not running"), std::string::npos);
  // No table at all — an empty one is a claim that there is nothing
  // to show.
  EXPECT_EQ(html.find("<table"), std::string::npos);
}

TEST(PolicyPage, AnUnguardedRuleSaysSoRatherThanShowingABlank) {
  auto html = RenderFragment(
      "fw/policy_rules",
      json{{"rules",
            PolicyRulesView(Ok(RulesBody(
                "edge", "listed",
                json::array({Rule("drop", "", false)}))))}});
  // "matches everything" and "we have no match to show" must not be
  // the same empty cell.
  EXPECT_NE(html.find("every packet"), std::string::npos);
  EXPECT_NE(html.find("stops here"), std::string::npos);
}

TEST(PolicyPage, ARejectIsDrawnAsOneInARuleAndAsTheDefault) {
  auto html = RenderFragment(
      "fw/policy_rules",
      json{{"rules",
            PolicyRulesView(Ok(RulesBody(
                "edge", "listed",
                json::array({Rule("reject", "pkt.dst_port == 23", true)}),
                json{{"action", "reject"}, {"line", 9},
                     {"stated", true}})))}});
  EXPECT_NE(html.find("<tr class=\"c-act-bar\" data-act=\"reject\">"),
            std::string::npos);
  EXPECT_NE(html.find("c-default-line\" data-act=\"reject\">"),
            std::string::npos);
  EXPECT_NE(html.find("default reject"), std::string::npos);
  // Every other default keeps the default's edge.
  auto drop = RenderFragment(
      "fw/policy_rules",
      json{{"rules",
            PolicyRulesView(Ok(RulesBody(
                "edge", "listed", json::array({Rule("drop", "", true)}),
                json{{"action", "drop"}, {"line", 9},
                     {"stated", true}})))}});
  EXPECT_NE(drop.find("c-default-line\" data-act=\"default\">"),
            std::string::npos);
}

TEST(PolicyPage, AnUnstatedDefaultNamesTheFallThrough) {
  auto html = RenderFragment(
      "fw/policy_rules",
      json{{"rules",
            PolicyRulesView(Ok(RulesBody(
                "edge", "listed", json::array({Rule("drop", "", true)}),
                json{{"action", "allow"}, {"line", 0},
                     {"stated", false}})))}});
  EXPECT_NE(html.find("falls through to ALLOW"), std::string::npos);
}

// -- The console pages -------------------------------------------------
//
// `test_ui_console.cc` proves what `Console` decides. These prove the
// templates draw it: the real `.inja` files, the real engine, and the
// framework's console layout around them.

constexpr int64_t kT0 = 1'796'576'000;

auto ConsoleEngine() -> ui::render::TemplateEngine {
  ui::render::TemplateEngineConfig cfg;
  cfg.search_paths = {FW_TEMPLATES_DIR, FW_FRAMEWORK_TEMPLATES_DIR};
  return ui::render::TemplateEngine(std::move(cfg));
}

auto RenderWith(const ui::render::TemplateEngine& eng,
                const std::string& name, json ctx) -> std::string {
  // What the adapter adds to every render: a box with every feature
  // on, unless the test says otherwise.
  if (ctx.is_object() && !ctx.contains("allow")) {
    ctx["allow"] = ConsoleAllowJson(::f::sysconfig::FeatureSet());
  }
  auto r = eng.Render(name, ctx);
  EXPECT_TRUE(r.has_value())
      << name << ": "
      << (r.has_value() ? std::string{} : r.error().message);
  return r.value_or(std::string{});
}

auto Has(const std::string& html, const std::string& what) -> bool {
  return html.find(what) != std::string::npos;
}

// Show `c` a healthy box and two drops.
auto Sample(Console* c) -> void {
  c->Ingest(fixture::FirstTick(kT0));
  auto in = fixture::Tick(kT0 + 1);
  in.drops = fixture::Ok(fixture::Drops(
      json::array(
          {fixture::Event(1, kT0 + 1, "10.9.1.2", 22,
                          "drop if pkt.proto == tcp and pkt.dst_port == 22",
                          14),
           fixture::Event(2, kT0 + 1, "10.9.1.7", 9999, "default drop",
                          15)}),
      2, 2));
  c->Ingest(std::move(in));
}

TEST(ConsoleLayout, TheShellRendersAroundAnyPage) {
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{.hostname = "fw-edge-01"});
  Sample(&c);
  const json ctx = {
      {"meta",
       {{"title", "Overview"},
        {"active", "overview"},
        {"section", "overview"},
        {"crumbs", {"box", "overview"}},
        {"user", "karl"},
        {"role", "viewer"},
        {"csrf", "tok123"},
        {"console", c.Shell("karl", NavRole::kViewer)}}},
      {"data", json::object()}};
  const auto html = RenderWith(eng, "console", ctx);
  // The five sections, the node, the status bar, the logout form with
  // its CSRF token, both logos.
  for (const char* want :
       {"data-nav=\"Overview\"", "data-nav=\"Traffic \u203a Drops\"",
        "data-nav=\"Policy \u203a Rules\"", "data-nav=\"Network\"",
        "data-nav=\"Settings\"", "fw-edge-01", "fd connected",
        "armed 3/3 ports", "policy rules.fw f6bab8f in sync",
        "f 0.15.1", "in memory", "/brand/lockup-dark.svg",
        "/brand/lockup-light.svg", "action=\"/logout\"",
        "name=\"csrf\" value=\"tok123\"",
        "name=\"csrf-token\" content=\"tok123\"", "data-key=\"t\"",
        "<!--EINHEIT_BODY-->", "data-live-url=\"/shell/live\""}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  // This page is the current one, and its section's sub-items carry
  // their counts.
  EXPECT_TRUE(Has(html, "data-key=\"o\" title=\"Overview (g o)\" "
                        "aria-current=\"page\""));
  EXPECT_TRUE(Has(html, "data-live=\"n_conns\">5<"));
  // No pending bar on a box with nothing unconfirmed.
  EXPECT_TRUE(Has(html, "data-live-show=\"pending\" hidden"));
  // A page of its own brings no HTMX and no socket.
  EXPECT_FALSE(Has(html, "htmx.min.js"));
  EXPECT_FALSE(Has(html, "ws-connect"));
}

TEST(ConsoleLayout, EveryPageLoadsTheClearButtonOfItsSearchFields) {
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{});
  c.Ingest(fixture::FirstTick(kT0));
  const json ctx = {{"meta",
                     {{"title", "x"}, {"active", ""}, {"user", "a"},
                      {"role", "viewer"}, {"csrf", "t"},
                      {"console", c.Shell("a", NavRole::kViewer)}}},
                    {"data", json::object()}};
  const auto html = RenderWith(eng, "console", ctx);
  EXPECT_TRUE(Has(html, "rel=\"stylesheet\" href=\"/brand/search.css\""));
  EXPECT_TRUE(Has(html, "<script src=\"/brand/search.js\" defer>"));
  EXPECT_TRUE(Has(html, "<script src=\"/brand/codefields.js\" defer>"));
  // The stylesheets every page had before are still there.
  EXPECT_TRUE(Has(html, "href=\"/brand/tools.css\""));
  EXPECT_TRUE(Has(html, "href=\"/brand/changes.css\""));
}

// Every <input ...> tag of a template, attributes and all.
auto InputTags(const std::string& text) -> std::vector<std::string> {
  std::vector<std::string> tags;
  for (auto at = text.find("<input"); at != std::string::npos;
       at = text.find("<input", at + 1)) {
    const auto end = text.find('>', at);
    if (end == std::string::npos) break;
    tags.push_back(text.substr(at, end - at + 1));
  }
  return tags;
}

auto ReadTemplate(const std::string& path) -> std::string {
  std::ifstream in(path);
  std::stringstream s;
  s << in.rdbuf();
  return s.str();
}

TEST(SearchFields, EveryFilterOfAPageOffersAClearButton) {
  namespace fs = std::filesystem;
  // What makes a field one that searches or filters: the framework's
  // live filter, a list's own filter (data-rows-filter names it), the
  // Changes history's, or a query a form sends as `q`.
  const std::regex rows_filter("data-rows-filter=\"#([\\w-]+)\"");
  std::vector<std::pair<std::string, std::string>> templates;
  std::set<std::string> filter_ids;
  for (const auto& e :
       fs::directory_iterator(std::string(FW_TEMPLATES_DIR) + "/fw")) {
    const auto text = ReadTemplate(e.path().string());
    for (std::sregex_iterator m(text.begin(), text.end(), rows_filter), z;
         m != z; ++m) {
      filter_ids.insert((*m)[1]);
    }
    templates.emplace_back(e.path().filename().string(), text);
  }
  const std::regex live_filter("\\sdata-(chg-)?filter[\\s>]");
  const std::regex id("\\sid=\"([\\w-]+)\"");
  int searches = 0;
  for (const auto& [name, text] : templates) {
    for (const auto& tag : InputTags(text)) {
      std::smatch m;
      const bool by_id = std::regex_search(tag, m, id) &&
                         filter_ids.contains(m[1].str());
      const bool search = by_id || std::regex_search(tag, live_filter) ||
                          Has(tag, "name=\"q\"");
      if (!search) continue;
      ++searches;
      EXPECT_TRUE(Has(tag, " data-search")) << name << ": " << tag;
    }
  }
  // Leases, Drops, Connections, NAT, Changes, its history, Interfaces,
  // Logs and a table's entries: the scan found them all.
  EXPECT_GE(searches, 9);
}

TEST(SearchFields, OnlyAFieldTheServerSearchedIsSentAgainWhenCleared) {
  // Logs and a table's entries are asked of the server: cleared, they
  // ask again for everything. A field that only filters what is on the
  // page has nothing to send.
  for (const char* file : {"logs.html.inja", "tables.html.inja"}) {
    bool found = false;
    for (const auto& tag :
         InputTags(ReadTemplate(std::string(FW_TEMPLATES_DIR) + "/fw/" +
                                file))) {
      if (!Has(tag, "name=\"q\"")) continue;
      found = true;
      EXPECT_TRUE(Has(tag, "data-search-submit")) << file;
    }
    EXPECT_TRUE(found) << file;
  }
  for (const char* file : {"leases.html.inja", "drops.html.inja"}) {
    EXPECT_FALSE(Has(ReadTemplate(std::string(FW_TEMPLATES_DIR) + "/fw/" +
                                  file),
                     "data-search-submit"))
        << file;
  }
}

TEST(ConsoleLayout, AClassicPageGetsAToolbarItsSocketAndNoCrumbsNeeded) {
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{});
  c.Ingest(fixture::DownTick(kT0));
  // What RenderError gives the layout: no section, no crumbs.
  const json ctx = {
      {"meta",
       {{"title", "Zones"},
        {"active", ""},
        {"user", ""},
        {"role", ""},
        {"csrf", ""},
        {"wrap", true},
        {"htmx", true},
        {"console", c.Shell("", NavRole::kViewer)}}},
      {"data", json::object()}};
  const auto html = RenderWith(eng, "console", ctx);
  EXPECT_TRUE(Has(html, "<span class=\"c-title\">Zones</span>"));
  EXPECT_TRUE(Has(html, "c-content c-legacy"));
  EXPECT_TRUE(Has(html, "ws-connect=\"/events\""));
  EXPECT_TRUE(Has(html, "htmx.min.js"));
  // fd is gone: the bar says why, and nobody is offered a logout.
  EXPECT_TRUE(Has(html, "fd not connected: fd is not running"));
  EXPECT_FALSE(Has(html, "action=\"/logout\""));
}

TEST(ConsoleLayout, AnUnconfirmedPolicyHasItsBar) {
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{});
  auto in = fixture::FirstTick(kT0);
  in.status["policy_unconfirmed"] = true;
  in.status["policy_pending"] = "v2";
  in.status["policy_revert_to"] = "v1";
  in.status["policy_revert_in_s"] = 61;
  c.Ingest(std::move(in));
  const json ctx = {{"meta",
                     {{"title", "x"}, {"active", ""}, {"user", "a"},
                      {"role", "admin"}, {"csrf", "t"},
                      {"console", c.Shell("a", NavRole::kAdmin)}}},
                    {"data", json::object()}};
  const auto html = RenderWith(eng, "console", ctx);
  EXPECT_TRUE(Has(html, "UNCONFIRMED"));
  EXPECT_TRUE(Has(html, "reverts to v1 in 1:01"));
  EXPECT_FALSE(Has(html, "data-live-show=\"pending\" hidden"));
}

TEST(OverviewPage, EveryPanelRendersWhatWasMeasured) {
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{.hostname = "fw-edge-01"});
  Sample(&c);
  // A sparkline needs two points ten seconds apart.
  c.Ingest(fixture::Tick(kT0 + 11));
  c.Ingest(fixture::Tick(kT0 + 12));
  const auto html = RenderWith(eng, "fw/overview", c.Overview("1h"));
  for (const char* want :
       {"data-cell=\"Datapath\"", ">Armed<", "data-cell=\"Received\"",
        "data-n=\"3000\" data-nk=\"rate\">3,000/s<", "<polyline points=",
        "data-plot-url=\"/api/plot?which="
        "throughput\"", "Drops by rule", "guests \u00b7 default drop :15",
        "Top dropped sources", "href=\"/traffic/drops?src=10.9.1.2\"",
        ">eth0<", ">native<", ">tcx<", "Recent changes", ">reloaded<",
        "f6bab8f", "data-timerange", "data-from=\"now-1h\"",
        "data-poll=\"/overview/part?part=cells\""}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  // Each polled region renders alone, as the browser re-fetches it.
  const auto data = c.Overview("15m");
  EXPECT_TRUE(Has(RenderWith(eng, "fw/overview_cells", data), "c-cell"));
  EXPECT_TRUE(Has(RenderWith(eng, "fw/overview_byrule", data), "c-bar"));
  EXPECT_TRUE(Has(RenderWith(eng, "fw/overview_bottom", data), "c-table"));
}

TEST(OverviewPage, WithFdGoneThePanelsSayWhyInsteadOfShowingEmptyTables) {
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{});
  c.Ingest(fixture::DownTick(kT0));
  const auto html = RenderWith(eng, "fw/overview", c.Overview("1h"));
  EXPECT_TRUE(Has(html, ">Unknown<"));
  EXPECT_TRUE(Has(html, "fd is not answering"));
  EXPECT_TRUE(Has(html, "cannot read this from fd"));
  EXPECT_FALSE(Has(html, "<tbody>"));
}

TEST(DropsPage, RowsCarryWhatTheInspectorAndTheKeysNeed) {
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{.hostname = "fw-edge-01"});
  Sample(&c);
  const auto page = RenderWith(eng, "fw/drops", c.Drops({}));
  for (const char* want :
       {"data-poll=\"/traffic/drops/rows\"", "data-keys",
        "data-inspect-url=\"/traffic/drops/inspect\"", "data-inspector",
        "data-pause", "data-filter", "data-chips",
        "data-plot-url=\"/api/plot?which=drops\"",
        "<tr data-row=\"2\"", "<tr data-row=\"1\"",
        "10.9.1.2:44334", "10.9.1.1:22",
        "drop if pkt.proto == tcp and pkt.dst_port == 22 :14",
        "2 shown of 2 matching, 2 held"}) {
    EXPECT_TRUE(Has(page, want)) << want;
  }
  // Newest first.
  EXPECT_LT(page.find("data-row=\"2\""), page.find("data-row=\"1\""));
}

TEST(DropsPage, TheThreeKindsOfEmptyAreThreeDifferentPages) {
  const auto eng = ConsoleEngine();
  Console down(ConsoleConfig{});
  down.Ingest(fixture::DownTick(kT0));
  Console off(ConsoleConfig{});
  auto in = fixture::FirstTick(kT0);
  in.drops = fixture::Ok(
      fixture::Drops(json::array(), 0, 0, /*enabled=*/false));
  off.Ingest(std::move(in));
  Console none(ConsoleConfig{});
  none.Ingest(fixture::FirstTick(kT0));

  const auto a = RenderWith(eng, "fw/drops_rows", down.Drops({}));
  const auto b = RenderWith(eng, "fw/drops_rows", off.Drops({}));
  const auto c = RenderWith(eng, "fw/drops_rows", none.Drops({}));
  EXPECT_TRUE(Has(a, "data-empty=\"down\""));
  EXPECT_TRUE(Has(a, "fd is not running"));
  EXPECT_TRUE(Has(b, "data-empty=\"off\""));
  EXPECT_TRUE(Has(b, "Drop events are off"));
  // How to turn them on, in the policy's own words.
  EXPECT_TRUE(Has(b, "zone wan = [eth0] { drop_events = on }"));
  EXPECT_TRUE(Has(b, "endpoints guests { drop_events = on }"));
  EXPECT_TRUE(Has(b, "href=\"/policy/rules\""));
  EXPECT_TRUE(Has(c, "data-empty=\"none\""));
  EXPECT_TRUE(Has(c, "No drops"));
  for (const auto* page : {&a, &b, &c}) {
    EXPECT_FALSE(Has(*page, "<table")) << *page;
  }
  EXPECT_NE(a, b);
  EXPECT_NE(b, c);
  EXPECT_NE(a, c);
}

TEST(DropsPage, TheInspectorExplainsAndTheRuleIsHighlightedNotEscaped) {
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{.hostname = "fw-edge-01"});
  Sample(&c);
  auto data = c.DropInspect(1);
  const auto code = data["code_html"].get<std::string>();
  data.erase("code_html");
  // What the adapter adds for a caller who may not change anything.
  data["can_act"] = false;
  const auto bare = RenderWith(eng, "fw/drop_inspect", data);
  ASSERT_TRUE(Has(bare, "<!--FWL_CODE-->"));
  const auto html = SpliceRaw(bare, "<!--FWL_CODE-->", code);
  for (const char* want :
       {"data-tab=\"explain\"", "data-tab=\"raw\"",
        "<span class=\"c-act\" data-act=\"drop\">drop</span>",
        "Dropped by a rule", "<dt>packet</dt>",
        "<span class=\"e-tok-drop\">drop</span>", "data-mark=\"drop\"",
        "rules.fw, as loaded (f6bab8f)",
        "$ einheit-f set rule guests allow tcp 22 from 10.9.1.2",
        "data-add-chip=\"src=10.9.1.2\"",
        "&quot;policy_match&quot;: &quot;match&quot;"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  // The raw tab is there and not the one shown first.
  EXPECT_TRUE(Has(html, "data-tabpanel=\"raw\" hidden"));

  auto gone_data = c.DropInspect(99);
  gone_data["can_act"] = false;
  const auto gone = RenderWith(eng, "fw/drop_inspect", gone_data);
  EXPECT_TRUE(Has(gone, "no longer held"));
  EXPECT_FALSE(Has(gone, "c-tab"));
}

TEST(DropsPage, WhatTheNetworkSentIsNeverMarkup) {
  // A rule text and an endpoint name are the operator's, but the page
  // must not depend on that.
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{});
  c.Ingest(fixture::FirstTick(kT0));
  auto in = fixture::Tick(kT0 + 1);
  auto ev = fixture::Event(1, kT0 + 1, "10.9.1.2", 22,
                           "drop if x # <img src=x onerror=alert(1)>", 14);
  ev["zone"] = "<script>alert(1)</script>";
  in.drops = fixture::Ok(fixture::Drops(json::array({ev}), 1, 1));
  c.Ingest(std::move(in));
  auto data = c.DropInspect(1);
  const auto code = data["code_html"].get<std::string>();
  data.erase("code_html");
  data["can_act"] = false;
  const auto html =
      SpliceRaw(RenderWith(eng, "fw/drop_inspect", data),
                "<!--FWL_CODE-->", code) +
      RenderWith(eng, "fw/drops_rows", c.Drops({})) +
      RenderWith(eng, "fw/overview", c.Overview("1h"));
  EXPECT_FALSE(Has(html, "<script>alert"));
  EXPECT_FALSE(Has(html, "<img"));
}

TEST(TrafficPages, ConnectionsAndNatRenderRowsAndTheirKindsOfEmpty) {
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{.hostname = "fw-edge-01"});
  Sample(&c);
  const auto ct = json::parse(R"([{"proto": "tcp", "src": "172.17.0.3",
      "dst": "146.75.122.132", "src_port": 47670, "dst_port": 80,
      "state": "established", "delivered": true, "packets": 402,
      "last_seen_ns": 5000000000}])");
  // What the route adds: whether the caller is an admin.
  const auto as = [](json data, bool admin) {
    data["may_admin"] = admin;
    data["may_run"] = admin;
    return data;
  };
  const auto page = RenderWith(
      eng, "fw/connections",
      as(c.Connections(fixture::Ok(ct), {}, 6'000'000'000ULL), false));
  for (const char* want :
       {"data-poll=\"/traffic/connections/rows\"", "data-keys",
        "172.17.0.3:47670", "146.75.122.132:80", ">established<",
        "1 shown of 1 matching, 1 tracked",
        // The raw reply rides on the row, escaped into the attribute.
        "data-raw=\"{&quot;delivered&quot;:true"}) {
    EXPECT_TRUE(Has(page, want)) << want;
  }
  // The fixture's fd is from before the kinds: a dash, no sheet, and
  // nothing that claims a fill level.
  EXPECT_TRUE(Has(page, "<td>\u2013</td>"));
  EXPECT_FALSE(Has(page, "ct-settings-sheet"));
  EXPECT_FALSE(Has(page, "table:"));
  // A viewer has no Diagnostics on a flow; whoever may run them pings
  // its source and traces to its destination, addresses without ports.
  EXPECT_FALSE(Has(page, "data-tool-link"));
  const auto mine = RenderWith(
      eng, "fw/connections",
      as(c.Connections(fixture::Ok(ct), {}, 6'000'000'000ULL), true));
  EXPECT_TRUE(Has(mine, "href=\"/network/diagnostics?tool=ping&amp;"
                        "target=172.17.0.3\""));
  EXPECT_TRUE(Has(mine, "href=\"/network/diagnostics?tool=trace&amp;"
                        "target=146.75.122.132\""));
  const auto down = RenderWith(
      eng, "fw/connections_rows",
      as(c.Connections(fixture::Down("fd is not answering"), {}, 0),
         false));
  EXPECT_TRUE(Has(down, "data-empty=\"down\""));
  EXPECT_FALSE(Has(down, "<table"));

  const auto nat = RenderWith(
      eng, "fw/nat",
      c.Nat(fixture::Ok(json{{"translations", json::array()}}), {}));
  EXPECT_TRUE(Has(nat, "This policy translates nothing"));
  EXPECT_TRUE(Has(nat, "data-poll=\"/traffic/nat/rows\""));
}

// A box whose fd knows the kinds of flow: its status and one flow.
auto KindsConsole(Console* c, int pressure_scale, int entries) -> void {
  c->Ingest(fixture::FirstTick(kT0));
  auto in = fixture::Tick(kT0 + 1);
  in.status["conntrack"] = json::parse(R"({
    "enabled": true, "timeout_s": 86400,
    "timeouts": {"tcp_established": 86400, "tcp_opening": 60,
                 "tcp_closing": 300, "tcp_closed": 10, "udp": 60,
                 "udp_stream": 300, "icmp": 30, "other": 600},
    "marks": true, "capacity": 65536, "capacity6": 0,
    "gc_interval_s": 10, "entries6": 0})");
  in.status["conntrack"]["pressure_scale"] = pressure_scale;
  in.status["conntrack"]["entries"] = entries;
  c->Ingest(std::move(in));
}

auto KindsFlows() -> json {
  return json::parse(R"([{"proto": "tcp", "src": "10.9.0.2",
      "dst": "203.0.113.10", "src_port": 40000, "dst_port": 22,
      "state": "established", "kind": "tcp_established", "idle_s": 75,
      "timeout_s": 86400, "delivered": true, "packets": 402,
      "last_seen_ns": 5000000000},
     {"proto": "udp", "src": "10.9.0.3", "dst": "9.9.9.9",
      "src_port": 5353, "dst_port": 53, "state": "established",
      "kind": "udp_stream", "idle_s": 2, "timeout_s": 300,
      "delivered": true, "packets": 2, "last_seen_ns": 5500000000}])");
}

TEST(ConnectionsPage, AFlowSaysItsKindItsIdleTimeAndItsTimeout) {
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{.hostname = "fw-edge-01"});
  KindsConsole(&c, 1000, 2);
  auto data = c.Connections(fixture::Ok(KindsFlows()), {}, 0);
  data["may_admin"] = true;
  data["may_run"] = true;
  const auto page = RenderWith(eng, "fw/connections", data);
  for (const char* want :
       {">Kind</th>", ">Idle</th>", ">Timeout</th>",
        "<td>tcp-established</td>", "<td>udp-stream</td>",
        "<td class=\"c-right\">1m 15s</td><td class=\"c-right\">1d</td>",
        "<td class=\"c-right\">2s</td><td class=\"c-right\">5m</td>",
        // How full the table is, beside what is listed.
        "2 tracked \u00b7 table: 2 of 65,536 flows (under 0.01%)",
        "id=\"ct-foot\" data-fill=\"good\"",
        // An admin forgets one flow from its row, after being told
        // that it is immediate, and all of them behind a typed word.
        "data-forget-flow data-post=\"/traffic/conntrack/forget\"",
        "data-body=\"{&quot;dst&quot;:&quot;203.0.113.10&quot;,"
        "&quot;dst_port&quot;:22,&quot;proto&quot;:&quot;tcp&quot;,"
        "&quot;src&quot;:&quot;10.9.0.2&quot;,&quot;src_port&quot;:40000}\"",
        "data-confirm-kind=\"immediate\"",
        "id=\"ct-forget-all\" data-forget-all data-word=\"forget all\"",
        // And sets the eight timeouts in a sheet.
        "<dialog class=\"c-sheet\" id=\"ct-settings-sheet\"",
        "data-sheet-open=\"ct-settings-sheet\"",
        "name=\"tcp_established\" value=\"86400\"",
        "name=\"tcp_closed\" value=\"10\"", "name=\"other\" value=\"600\"",
        "id=\"ct-settings-save\" data-post=\"/traffic/conntrack/set\"",
        "einheit-f set conntrack tcp-established 86400",
        "swept every 10s."}) {
    EXPECT_TRUE(Has(page, want)) << want;
  }
  EXPECT_FALSE(Has(page, "id=\"ct-pressure\""));
  std::size_t fields = 0;
  for (auto at = page.find("<label class=\"c-fld\" data-kind=");
       at != std::string::npos;
       at = page.find("<label class=\"c-fld\" data-kind=", at + 1)) {
    ++fields;
  }
  EXPECT_EQ(fields, 8U);
}

TEST(ConnectionsPage, AnyoneButAnAdminReadsTheTimeoutsAndChangesNothing) {
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{.hostname = "fw-edge-01"});
  KindsConsole(&c, 1000, 2);
  auto data = c.Connections(fixture::Ok(KindsFlows()), {}, 0);
  data["may_admin"] = false;
  data["may_run"] = false;
  const auto page = RenderWith(eng, "fw/connections", data);
  // The values are there to read.
  EXPECT_TRUE(Has(page, "<dt>tcp-established</dt><dd>1d"));
  EXPECT_TRUE(Has(page, "<td>tcp-established</td>"));
  EXPECT_TRUE(Has(page, "An admin sets them."));
  for (const char* gone :
       {"data-post=\"/traffic/conntrack/forget\"", "data-forget-all",
        "data-post=\"/traffic/conntrack/set\"", "name=\"tcp_established\"",
        ">Forget</span>"}) {
    EXPECT_FALSE(Has(page, gone)) << gone;
  }
}

TEST(ConnectionsPage, ATableUnderPressureSaysSoOverTheList) {
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{.hostname = "fw-edge-01"});
  KindsConsole(&c, 500, 52429);
  auto data = c.Connections(fixture::Ok(KindsFlows()), {}, 0);
  data["may_admin"] = true;
  data["may_run"] = true;
  const auto rows = RenderWith(eng, "fw/connections_rows", data);
  EXPECT_TRUE(Has(rows, "id=\"ct-pressure\" data-state=\"warn\""));
  EXPECT_TRUE(Has(rows, "every idle timeout is at 50%"));
  EXPECT_TRUE(Has(rows, "data-fill=\"warn\""));
  const auto page = RenderWith(eng, "fw/connections", data);
  // The sheet says what is set and what applies now.
  EXPECT_TRUE(Has(page, "tcp-established <span class=\"c-word\" "
                        "data-state=\"warn\">now 12h</span>"));
  Console full(ConsoleConfig{});
  KindsConsole(&full, 333, 65536);
  auto full_data = full.Connections(fixture::Ok(KindsFlows()), {}, 0);
  full_data["may_admin"] = false;
  full_data["may_run"] = false;
  const auto full_rows =
      RenderWith(eng, "fw/connections_rows", full_data);
  EXPECT_TRUE(Has(full_rows, "id=\"ct-pressure\" data-state=\"bad\""));
  EXPECT_TRUE(Has(full_rows, "The table is full"));
}

// What the Settings page is given: what the System page showed of fd
// and the dashboard, and the box's change rules (SettingsData).
auto SettingsPage(const std::string& role, const std::string& rules_text,
                  bool policy = true, bool system = true) -> json {
  Console c(ConsoleConfig{.hostname = "fw-edge-01"});
  Sample(&c);
  auto data = c.System("karl", role);
  data.erase("account");
  SettingsInput in;
  in.starts = {{"/", "Overview"}, {"/policy/rules", "Policy, Rules"}};
  in.rules = f::sysconfig::ParseChangeRules(
      rules_text, rules_text.empty() ? "" : "/etc/f/change-rules.yaml");
  if (rules_text.empty()) in.rules.source.clear();
  in.role = role;
  in.policy_changes = policy;
  in.system_changes = system;
  data["rules"] = SettingsView(in)["rules"];
  data["user"] = "karl";
  data["role"] = role;
  data["moved"] = MovedAnchors().dump();
  return data;
}

// What My account is given (AccountData): the view, and the user's
// preferences as SettingsView groups them.
auto AccountPage(const std::string& role, bool policy = true) -> json {
  AccountInput in;
  in.user = "karl";
  in.role = role;
  in.ssh = json{{"shown", false}};
  auto data = AccountView(in);
  SettingsInput s;
  s.starts = {{"/", "Overview"}, {"/policy/rules", "Policy, Rules"}};
  s.prefs.theme = "light";
  s.prefs.editor_vim = true;
  s.prefs.start = "/policy/rules";
  s.role = role;
  s.policy_changes = policy;
  s.system_changes = true;
  data["groups"] = SettingsView(s)["groups"];
  return data;
}

TEST(SettingsPage, KeepsWhatTheSystemPageShowed) {
  const auto eng = ConsoleEngine();
  const auto html =
      RenderWith(eng, "fw/settings", SettingsPage("admin", ""));
  // Short values in a grid of short labels; the long of a value is
  // behind "more", and a moment is written in the reader's way.
  EXPECT_TRUE(Has(html, "<dt>Version</dt><dd>0.15.1 <span "
                        "class=\"c-dim\">c43eb3f6</span></dd>"));
  EXPECT_TRUE(Has(html, "<dt>History</dt><dd>24 h <span class=\"c-dim\">"
                        "in memory</span><button type=\"button\" "
                        "class=\"c-info c-info-more\""));
  EXPECT_TRUE(Has(html, "lost when the dashboard restarts"));
  EXPECT_TRUE(Has(html, "<dt>Since</dt><dd><time data-ts=\""));
  for (const char* gone :
       {"<dt>last known good</dt>", "<dt>collecting since</dt>",
        "<dt>can change</dt>", "(c43eb3f6989d, Release)"}) {
    EXPECT_FALSE(Has(html, gone)) << gone;
  }
  // The rules and the box, each under its own heading.
  for (const char* want :
       {"id=\"change-rules\"", "id=\"this-box\"", ">Settings</span>"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
}

TEST(SettingsPage, HoldsNothingOfTheSignedInUsersOwn) {
  const auto eng = ConsoleEngine();
  for (const char* role : {"admin", "operator", "viewer"}) {
    const auto html =
        RenderWith(eng, "fw/settings", SettingsPage(role, "review: on\n"));
    // No preference, no key, no account, nothing of SSH or of the
    // console's certificate: My account and Settings, Access have them.
    for (const char* gone :
         {"id=\"my-preferences\"", "data-pref=\"", "id=\"my-account\"",
          "id=\"ssh-key-form\"", "id=\"ssh\"", "id=\"console-certificate\"",
          "<dt>User</dt>", "aria-label=\"Account\""}) {
      EXPECT_FALSE(Has(html, gone)) << role << ": " << gone;
    }
    // Where they went, said and linked.
    EXPECT_TRUE(Has(html, "<a href=\"/account\">My account</a>")) << role;
    EXPECT_TRUE(Has(html, "<a href=\"/settings/access\">Access</a>"))
        << role;
  }
}

TEST(SettingsPage, SendsTheOldAnchorsOnToWhereTheyAreNow) {
  const auto eng = ConsoleEngine();
  const auto html =
      RenderWith(eng, "fw/settings", SettingsPage("admin", ""));
  // settings.js reads the map from the page; as an attribute, escaped.
  EXPECT_TRUE(Has(html, "data-moved=\"{&quot;console-certificate&quot;:"
                        "&quot;/settings/access#console-certificate&quot;"));
  EXPECT_TRUE(Has(html, "&quot;my-preferences&quot;:&quot;"
                        "/account#my-preferences&quot;"));
  EXPECT_TRUE(Has(html, "data-settings-page"));
}

TEST(AccountPage, MyPreferencesAreControlsThatShowWhatIsChosen) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/account", AccountPage("viewer"));
  for (const char* want :
       {"id=\"my-preferences\"",
        // A choice of one, with the chosen option pressed.
        "data-choice=\"theme\" data-pref=\"theme\" "
        "data-chosen=\"light\"",
        "data-value=\"light\" aria-pressed=\"true\">Light<",
        "data-value=\"dark\" aria-pressed=\"false\">Dark<",
        "data-value=\"system\" aria-pressed=\"false\">System<",
        "data-pref=\"density\"", "data-pref=\"time_style\"",
        "data-pref=\"time_zone\"", "data-pref=\"editor_theme\"",
        "data-pref=\"editor_wrap\"", "data-pref=\"editor_tab\"",
        "data-pref=\"editor_spell\" data-chosen=\"on\"",
        // Vim keys are on for this user.
        "data-pref=\"editor_vim\" data-chosen=\"on\"",
        // The start page is one of the pages this user can open.
        "<option value=\"/policy/rules\" selected>Policy, Rules</option>",
        // A number with its range and unit.
        "data-pref=\"editor_font\" min=\"11\" max=\"22\"",
        ">px<",
        // The long of it is behind an i, not on the page.
        "popovertarget=\"about-theme\"", "id=\"about-editor_vim\"",
        // Each control has somewhere to say that it was saved.
        "data-set-state", "data-settings-page"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
}

TEST(AccountPage, EditorPreferencesOnlyWhereThePolicyIsEdited) {
  const auto eng = ConsoleEngine();
  const auto html =
      RenderWith(eng, "fw/account", AccountPage("admin", false));
  EXPECT_FALSE(Has(html, "data-pref=\"editor_vim\""));
  EXPECT_FALSE(Has(html, "id=\"prefs-editor\""));
  EXPECT_TRUE(Has(html, "data-pref=\"theme\""));
}

TEST(SettingsPage, AnAdminSetsTheChangeRulesAndTheOthersReadThem) {
  const auto eng = ConsoleEngine();
  const auto text =
      "review: on\ntests: must-pass\nconfirm-default: 10\n";
  const auto admin =
      RenderWith(eng, "fw/settings", SettingsPage("admin", text));
  for (const char* want :
       {"data-rule=\"review\" data-chosen=\"on\"",
        "data-rule=\"tests\" data-chosen=\"must-pass\"",
        "data-value=\"must-pass\" aria-pressed=\"true\">Must pass<",
        "data-value=\"override-reason\" aria-pressed=\"false\"",
        "data-rule=\"confirm-default\" data-was=\"10\"",
        "data-rule=\"confirm-min\"", "data-rule=\"confirm-max\"",
        "data-rule=\"confirm-required\"", "data-rule=\"comment\"",
        // A rule that is not at its default says so.
        "data-setting=\"review\" data-default=\"off\" "
        "data-changed=\"true\"",
        "data-setting=\"comment\" data-default=\"off\" "
        "data-changed=\"false\"",
        "class=\"c-word c-set-changed\"",
        // Where they are kept and how the CLI sets them, behind the i.
        "einheit-f set change-rule", "/etc/f/change-rules.yaml",
        ">admin</span>"}) {
    EXPECT_TRUE(Has(admin, want)) << want;
  }
  EXPECT_FALSE(Has(admin, "data-rule-value"));

  for (const char* role : {"operator", "viewer"}) {
    const auto html =
        RenderWith(eng, "fw/settings", SettingsPage(role, text));
    // Their values, and no control that would be refused.
    EXPECT_FALSE(Has(html, "data-rule=\"")) << role;
    EXPECT_TRUE(Has(html, "data-rule-value=\"review\">On<")) << role;
    EXPECT_TRUE(Has(html, "data-rule-value=\"tests\">Must pass<")) << role;
    EXPECT_TRUE(Has(html, "data-rule-value=\"confirm-default\">10 min<"))
        << role;
    EXPECT_TRUE(Has(html, "an admin sets these")) << role;
    EXPECT_TRUE(Has(html, ">read only</span>")) << role;
  }
}

TEST(SettingsPage, ARuleAboutWhatThisBoxDoesNotDoIsNotThere) {
  const auto eng = ConsoleEngine();
  // The policy is not edited from this box: no tests rule; the rules
  // that bind the system configuration stay.
  const auto no_policy = RenderWith(
      eng, "fw/settings", SettingsPage("admin", "", false, true));
  EXPECT_FALSE(Has(no_policy, "data-rule=\"tests\""));
  EXPECT_TRUE(Has(no_policy, "data-rule=\"confirm-required\""));
  // Nothing is changed from this box at all: no rules section.
  const auto nothing = RenderWith(
      eng, "fw/settings", SettingsPage("admin", "", false, false));
  EXPECT_FALSE(Has(nothing, "id=\"change-rules\""));
  EXPECT_FALSE(Has(nothing, "data-rule=\""));
  EXPECT_TRUE(Has(nothing, "id=\"this-box\""));
}

TEST(SettingsPage, ARulesFileInErrorIsSaidOnThePage) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(
      eng, "fw/settings", SettingsPage("admin", "review: maybe\n"));
  EXPECT_TRUE(Has(html, "id=\"rules-error\""));
  EXPECT_TRUE(Has(html, "neither on nor off"));
  EXPECT_TRUE(Has(html, "no change is applied until the file is fixed"));
}

TEST(SettingsPage, NoCopyCarriesAnEmDash) {
  const auto eng = ConsoleEngine();
  for (const char* role : {"admin", "viewer"}) {
    for (const auto& html :
         {RenderWith(eng, "fw/settings", SettingsPage(role, "review: on\n")),
          RenderWith(eng, "fw/account", AccountPage(role))}) {
      EXPECT_FALSE(Has(html, "—")) << role;
      EXPECT_FALSE(Has(html, "&mdash;")) << role;
    }
  }
}

// -- The policy pages ----------------------------------------------------

constexpr const char* kCandidate =
    "table banned { kind = ipv4 max = 65536 ttl = 600 }\n"
    "zone wan = [eth0]\n"
    "\n"
    "@xdp(wan)\n"
    "count wan_total\n"
    "drop if pkt.src_ip in banned\n"
    "allow if conntrack(pkt).state in [established, related]\n"
    "# Reaching the box to configure it.\n"
    "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
    "default drop\n";

// What every policy page is given about the caller and the candidate
// (ui_adapter.cc, PolicyCommon), for a caller who may change things.
auto PolicyCommon(bool may_change, bool dirty) -> json {
  return {{"may_change", may_change},
          {"role", may_change ? "admin" : "viewer"},
          {"unwritable", ""},
          {"read_only_why",
           may_change ? "" : "Your role (viewer) may look and may not "
                             "change anything."},
          {"file", "rules.fw"},
          {"pending", false},
          {"candidate",
           {{"exists", dirty}, {"dirty", dirty}, {"stale", false},
            {"edit_count", dirty ? 2 : 0},
            {"edits", json::array()}}}};
}

// The builder's rows as the route decorates them (RulesData).
auto RulesPage(bool may_change, bool dirty) -> json {
  auto data = PolicyCommon(may_change, dirty);
  auto view = BuilderView(kCandidate);
  for (auto& z : view["zones"]) {
    z["selected"] = true;
    z["count"] = z["rows"].size();
    const auto obs = ReadZoneObserving(kCandidate, z.value("zone", ""));
    z["moved"] = 2;
    z["move_note"] = "Rule 2 moved. fwl test: 3 of 3 pass with the new "
                     "order.";
    z["move_state"] = "ok";
    z["observable"] = obs.editable;
    z["drop_events"] = obs.drop_events;
    z["stats"] = obs.stats;
    z["ports"] = "eth0";
    z["ports_all"] = "eth0";
    z["counts"] = true;
    z["dropped"] = "\u221212/s";
    z["dropping"] = true;
    for (auto& row : z["rows"]) {
      row["hits"] = row.value("counter", "").empty() ? "" : "62,630";
      row.update(RuleCells(row));
      row["rule_json"] = row["rule"].dump();
    }
  }
  data["zones"] = view["zones"];
  data["other_blocks"] =
      json::array({{{"line", 44}, {"header", "@tc_ingress(guests)"}}});
  data["zone"] = "wan";
  data["zones_json"] =
      R"([{"value":"wan","label":"wan","sub":"eth0","count":"6 rules"}])";
  data["zone_count"] = 1;
  data["tables"] = json::array({"banned"});
  data["kinds_json"] = "[]";
  data["select"] = "";
  data["prefill"] = "{}";
  data["has_prefill"] = false;
  return data;
}

TEST(RulesPage, AnAdminGetsRowsAFormAndTheWayToReview) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/rules", RulesPage(true, true));
  for (const char* want :
       {"id=\"rules-table\" data-keys", "id=\"rule-form\"",
        "data-zone=\"wan\"", "name=\"action\"", "name=\"ports\"",
        "name=\"src_kind\"", "name=\"dst_kind\"", "name=\"dst_table\"",
        // The zone is chosen from a picker and a side list that says
        // what each zone holds and drops, not from a row of tabs.
        "id=\"zone-picker\" data-picker",
        "data-go=\"/policy/rules?zone={value}\"", ">\u221212/s<",
        // One column: the list, and the form in a sheet over it.
        "<dialog class=\"c-sheet\" id=\"rule-sheet\"", "data-rule-add",
        "class=\"c-rule-dst\">Destination</th>",
        // A rule the form holds: its parts, and its one line for a card.
        "class=\"c-rule-port\">:22</td>",
        "aria-hidden=\"true\">tcp  any \u2192 any :22</td>",
        // The action is a word with the row's edge, never a pill.
        "data-act=\"allow\"", "<span class=\"c-act\">allow</span>",
        "data-act=\"default\"", "data-move=\"up\"", "data-edit",
        // The form offers the four actions the builder writes.
        "<option value=\"drop\">drop</option><option value=\"reject\">"
        "reject</option><option value=\"count\">count</option>",
        "id=\"rule-preview\"", "candidate: 2 edits, not applied",
        "href=\"/changes/pending\"", "data-post=\"/policy/discard\"",
        // A row the form holds carries its values; one it does not is
        // FWL to be highlighted, and says so to the form.
        "data-editable=\"true\"", "data-editable=\"false\"",
        "<code data-fwl>allow if conntrack(pkt).state in [established, "
        "related]</code>",
        "data-comment=\"Reaching the box to configure it.\"",
        "&quot;ports&quot;:&quot;22&quot;", ">62,630<",
        "data-default=\"true\"", "@tc_ingress(guests)",
        "href=\"/policy/editor?line=44\"", "aria-current=\"page\">Builder"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  EXPECT_FALSE(Has(html, "data-readonly"));
  // Every rule but the default has a grip to drag it by, the default
  // says why it has none, and the row that moved says what the tests
  // made of it.
  EXPECT_TRUE(Has(html, "data-grip data-own-click aria-pressed=\"false\" "
                        "aria-label=\"Move rule 1: "));
  // The zone list beside the rules is gone, and so is every pill.
  EXPECT_FALSE(Has(html, "zones-list"));
  EXPECT_FALSE(Has(html, "c-pill"));
  EXPECT_TRUE(Has(html, "aria-disabled=\"true\" title=\"The zone&#39;s "
                        "default stays last") ||
              Has(html, "aria-disabled=\"true\" title=\"The zone's "
                        "default stays last"));
  EXPECT_TRUE(Has(html, "data-moved=\"true\""));
  EXPECT_TRUE(Has(html, "fwl test: 3 of 3 pass with the new order"));
  EXPECT_TRUE(Has(html, "id=\"rules-live\" aria-live=\"assertive\""));
  // What the zone does not observe yet can be turned on, as an edit of
  // the candidate.
  EXPECT_TRUE(Has(html, "Enable drop events"));
  EXPECT_TRUE(Has(html, "&quot;what&quot;: &quot;drop_events&quot;") ||
              Has(html, "\"what\": \"drop_events\""));
  EXPECT_TRUE(Has(html, "<b data-observing=\"stats\">not counting</b>"));
  // FWL as written: the sheet's second mode, its own editor and
  // position, and on every row "insert FWL above".
  for (const char* want :
       {"id=\"rule-mode\"", "data-mode=\"fwl\"", "id=\"rule-raw\"",
        "name=\"raw_position\"", "data-when=\"raw-add\"",
        "data-when=\"raw-edit\"", "id=\"raw-check\"",
        "data-insert aria-label=\"Insert FWL above rule 1\"",
        "data-source=\""}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
}

TEST(RulesPage, ProxiesAreDeclaredChangedAndDeletedThere) {
  const auto eng = ConsoleEngine();
  auto data = RulesPage(true, true);
  const auto doc = std::string(
      "upstream squid { address = 10.0.2.5 port = 3128 }\n"
      "upstream local { address = 10.0.2.1 port = 3129 "
      "mode = transparent }\n"
      "upstream odd { address = 10.0.2.9 port = 1 mode = splice }\n") +
      kCandidate +
      "proxy to squid if pkt.proto == tcp and pkt.dst_port == 80\n";
  const auto view = BuilderView(doc);
  data["upstreams"] = view["upstreams"];
  data["upstream_decls"] = view["upstream_decls"];
  const auto html = RenderWith(eng, "fw/rules", data);
  for (const char* want :
       {"id=\"upstreams\"", "id=\"upstream-new\" data-upstream",
        "<dialog class=\"c-sheet\" id=\"upstream-sheet\"",
        "name=\"address\" data-w=\"ip\"", "name=\"port\" data-w=\"port\"",
        "data-body=\"{&quot;op&quot;: &quot;upstream_set&quot;}\"",
        "data-upstream-row=\"squid\"", ">10.0.2.5<", ">3128<",
        "aria-label=\"Change proxy squid\"",
        // Handed connections: it cannot go until its rules do.
        "aria-label=\"Delete proxy squid\" disabled",
        // A transparent one is the form's too, said in its row, and the
        // sheet asks how f connects.
        "aria-label=\"Change proxy local\"",
        ">from the client's address<", ">PROXY v2 header<",
        "<select name=\"mode\"><option value=\"proxy_v2\">",
        "<option value=\"transparent\">",
        // A mode the form does not write is the editor's.
        "aria-label=\"Open proxy odd in the editor\"",
        "&quot;op&quot;: &quot;upstream_remove&quot;, &quot;zone&quot;: "
        "&quot;wan&quot;, &quot;name&quot;: &quot;local&quot;"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  EXPECT_FALSE(Has(html, "aria-label=\"Delete proxy local\" disabled"));
  // None declared: the way to declare one, and the form says where.
  data = RulesPage(true, true);
  data["upstreams"] = json::array();
  data["upstream_decls"] = json::array();
  const auto none = RenderWith(eng, "fw/rules", data);
  EXPECT_TRUE(Has(none, "<strong>No proxy</strong>"));
  EXPECT_TRUE(Has(none, "hand to proxy (declare a proxy below)"));
  // A viewer is shown the proxies and offered no change.
  data = RulesPage(false, false);
  data["upstreams"] = view["upstreams"];
  data["upstream_decls"] = view["upstream_decls"];
  const auto look = RenderWith(eng, "fw/rules", data);
  EXPECT_TRUE(Has(look, "data-upstream-row=\"squid\""));
  EXPECT_FALSE(Has(look, "upstream-sheet"));
  EXPECT_FALSE(Has(look, "data-post="));
}

TEST(RulesPage, AViewerGetsTheRulesAndNoControl) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/rules", RulesPage(false, false));
  EXPECT_TRUE(Has(html, "data-readonly"));
  EXPECT_TRUE(Has(html, "may look and may not change anything"));
  EXPECT_TRUE(Has(html, "id=\"rules-table\""));
  EXPECT_TRUE(Has(html, "rules.fw as it is loaded"));
  for (const char* gone :
       {"id=\"rule-form\"", "data-post=", "href=\"/changes/pending\"",
        "Add rule", "data-move=", "id=\"rule-mode\"", "id=\"rule-raw\"",
        "data-insert", "raw_position"}) {
    EXPECT_FALSE(Has(html, gone)) << gone;
  }
  EXPECT_TRUE(Has(html, "id=\"rule-readonly\""));
  EXPECT_FALSE(Has(html, "data-grip"));
  // He is told what the zone observes and offered no way to change it.
  EXPECT_TRUE(Has(html, "data-observing=\"drop_events\">off<"));
  EXPECT_FALSE(Has(html, "Enable drop events"));
}

// The Tables page as the route assembles it (TablesData).
auto TablesPage(bool may_change, bool learned) -> json {
  auto data = PolicyCommon(may_change, false);
  data["kinds_json"] = R"([{"name":"ipv4","by_rules":true}])";
  data["names_json"] = R"(["banned","blocked"])";
  data["fd_up"] = true;
  data["fd_error"] = "";
  data["has_selected"] = true;
  auto row = [](const char* name, bool is_learned, bool selected) {
    return json{{"name", name}, {"kind", "ipv4"}, {"max", "1024"},
                {"ttl", is_learned ? "600 s" : "\u2013"},
                {"feed", is_learned ? "learned: written by remember rules"
                                    : "by hand and from /etc/f/t.txt"},
                {"learned", is_learned}, {"writable", !is_learned},
                {"entries", "2"}, {"reads", 1}, {"writes", is_learned ? 1 : 0},
                {"state", "loaded"}, {"state_text", "loaded"},
                {"loaded", true}, {"last", "loaded at 19:20"},
                {"source", "/etc/f/t.txt"},
                {"action", is_learned ? "Entries" : "Add entries"},
                {"action_href",
                 std::string("/policy/tables?table=") + name +
                     (is_learned ? "#entries" : "&do=add")},
                {"selected", selected}};
  };
  data["tables"] = json::array({row("banned", true, learned),
                                row("blocked", false, !learned)});
  auto sel = row(learned ? "banned" : "blocked", learned, true);
  sel["declared"] = true;
  sel["editable"] = true;
  sel["simple"] = true;
  sel["line"] = 4;
  sel["decl_json"] = "{}";
  sel["fwl"] = "table x {\n  kind = ipv4\n}";
  sel["refs"] = json::array(
      {{{"href", "/policy/rules?zone=wan&select=3"}, {"where", "wan rule 3"},
        {"zone", "wan"}, {"rule", "rule 3"},
        {"line", 16}, {"text", "drop if pkt.src_ip in x"},
        {"writes", false}}});
  sel["rows"] = json::array(
      {{{"entry", "<b>10.9.0.66</b>"}, {"age", "2m"}, {"left", "8m"}}});
  sel["q"] = "";
  sel["matched"] = 1;
  sel["total"] = 1;
  sel["truncated"] = false;
  sel["page"] = 1;
  sel["pages"] = 1;
  sel["prev"] = 0;
  sel["next"] = 0;
  sel["can_write"] = may_change && !learned;
  sel["can_forget"] = may_change && learned;
  sel["can_reload"] = may_change && !learned;
  sel["can_declare"] = may_change;
  sel["why_no_write"] =
      may_change ? (learned ? "Rules fill this table (remember)." : "")
                 : "Your role may look at the entries and may not change "
                   "them.";
  sel["step"] = may_change && learned ? "new" : "";
  sel["writable_body"] = "{}";
  sel["example"] = "203.0.113.7";
  sel["entry_words"] = "one IPv4 address, like 203.0.113.7";
  sel["focus_add"] = false;
  data["sel"] = sel;
  return data;
}

TEST(NumbersOnPages, ATablesEntriesAndItsMaximumAreNumbers) {
  const auto eng = ConsoleEngine();
  auto data = TablesPage(true, false);
  data["tables"][1]["entries"] = "120,000";
  data["tables"][1]["entries_n"] = "120000";
  data["tables"][1]["max"] = "131072";
  auto html = RenderWith(eng, "fw/tables", data);
  EXPECT_TRUE(Has(html, "data-n=\"120000\">120,000<"));
  EXPECT_TRUE(Has(html, "data-n=\"131072\">131,072<"));
  ui::numbers::ScopedFormat compact({.style = "compact", .group = ","});
  html = RenderWith(eng, "fw/tables", data);
  EXPECT_TRUE(Has(html, "data-n=\"131072\">131.1k<"));
}

TEST(TablesPage, SaysWhichChangesArePolicyAndWhichAreImmediate) {
  const auto eng = ConsoleEngine();
  const auto fed = RenderWith(eng, "fw/tables", TablesPage(true, false));
  for (const char* want :
       {"id=\"table-new\"", "id=\"table-edit\"", "id=\"table-delete\"",
        "is a policy change: it goes into your candidate",
        // What was a sentence beside the buttons is behind the "i".
        "popovertarget=\"tables-about\"", "popovertarget=\"entries-about\"",
        "data-entries=\"add\"", "data-entries=\"replace\"",
        "data-entries=\"reload\"", "data-entries=\"remove\"",
        // One entry is typed and added; a list is pasted or picked.
        "id=\"entry-one\"", "placeholder=\"203.0.113.7\"",
        "id=\"entry-one-add\"", "data-entries=\"file\"",
        "id=\"entries-file\"",
        "einheit-f table add blocked 203.0.113.7",
        // Every row says what can be done with its entries.
        "data-table-action href=\"/policy/tables?table=blocked&amp;do=add\"",
        "data-table-action href=\"/policy/tables?table=banned#entries\"",
        ">Add entries</a>", ">Entries</a>",
        ">immediate<", "href=\"/policy/rules?zone=wan&amp;select=3\"",
        "name=\"q\"",
        // Used by is a table: zone, rule, access, statement.
        "<th>Zone</th><th>Rule</th><th>Access</th><th>Statement</th>",
        "<td class=\"c-nowrap\">wan</td>", ">rule 3</a>",
        "data-state=\"info\">reads</span>",
        "<code data-fwl>drop if pkt.src_ip in x</code>"}) {
    EXPECT_TRUE(Has(fed, want)) << want;
  }
  // No pill anywhere, and a row's button is in a column of its own.
  EXPECT_FALSE(Has(fed, "c-pill"));
  EXPECT_TRUE(Has(fed, "<td class=\"c-right\"><a class=\"c-btn c-btn-sm"));
  EXPECT_FALSE(Has(fed, "data-entries=\"forget\""));
  // An entry is data from the network's side: never markup.
  EXPECT_FALSE(Has(fed, "<b>10.9.0.66</b>"));
  EXPECT_TRUE(Has(fed, "&lt;b&gt;10.9.0.66&lt;/b&gt;"));

  // A table rules write: its entries can only be forgotten, and say
  // how old they are and how long they have.
  const auto learned = RenderWith(eng, "fw/tables", TablesPage(true, true));
  EXPECT_TRUE(Has(learned, "data-entries=\"forget\""));
  EXPECT_TRUE(Has(learned, "<th class=\"c-right\">Time left</th>"));
  EXPECT_TRUE(Has(learned, ">8m<"));
  EXPECT_FALSE(Has(learned, "data-entries=\"add\""));
  EXPECT_FALSE(Has(learned, "id=\"entry-one\""));
  // It says why nothing can be added, and offers the step there is.
  EXPECT_TRUE(Has(learned, "id=\"entries-why\" data-step=\"new\""));
  EXPECT_TRUE(Has(learned, "Rules fill this table (remember)."));
  EXPECT_TRUE(Has(learned, "id=\"entries-step\" data-new-table>"));
  EXPECT_TRUE(Has(learned, "</svg>New table</button>"));
}

TEST(TablesPage, ATableThatCannotBeWrittenOffersTheStepThatMakesItSo) {
  const auto eng = ConsoleEngine();
  // Only in the candidate: review and apply, on the row and in the
  // panel.
  auto data = TablesPage(true, false);
  data["tables"][1]["action"] = "Review";
  data["tables"][1]["action_href"] = "/changes/pending";
  data["sel"]["can_write"] = false;
  data["sel"]["can_reload"] = false;
  data["sel"]["loaded"] = false;
  data["sel"]["step"] = "review";
  data["sel"]["why_no_write"] = "This table is in your candidate and not "
                                "on the box yet.";
  const auto fresh = RenderWith(eng, "fw/tables", data);
  EXPECT_TRUE(Has(fresh, "data-table-action href=\"/changes/pending\""));
  EXPECT_TRUE(Has(fresh, "id=\"entries-step\" href=\"/changes/pending\""));
  EXPECT_TRUE(Has(fresh, "Review</a>"));
  EXPECT_TRUE(Has(fresh, "not on the box yet"));
  EXPECT_FALSE(Has(fresh, "id=\"entry-one\""));

  // Fed from a file: one button declares it writable, in the candidate.
  data = TablesPage(true, false);
  data["sel"]["can_write"] = false;
  data["sel"]["step"] = "writable";
  data["sel"]["why_no_write"] = "fd fills this table from /etc/f/t.txt.";
  data["sel"]["writable_body"] = R"({"op":"replace","writable":"true"})";
  const auto fed = RenderWith(eng, "fw/tables", data);
  EXPECT_TRUE(Has(fed, "data-post=\"/policy/tables/declare\""));
  EXPECT_TRUE(Has(fed, "Make writable</button>"));
  EXPECT_TRUE(Has(fed, "&quot;writable&quot;:&quot;true&quot;"));
  EXPECT_TRUE(Has(fed, "data-confirm=\"Make blocked writable?\""));
  // It can still be re-read from its file.
  EXPECT_TRUE(Has(fed, "data-entries=\"reload\""));
}

// Policy, Forwards as the route assembles it (ForwardsData): a loaded
// policy with one forward, and a candidate that adds one and holds a
// dnat the form cannot.
auto ForwardsPage(bool may_change, bool hairpin = false) -> json {
  const std::string base =
      "zone wan = [wan0]\nzone lan = [lan0]\n\n@xdp(wan)\n"
      "allow if conntrack(pkt).state in [established, related]\n"
      "default drop\n\n@xdp(lan)\nmasquerade\nredirect to wan\n";
  f::policy::ForwardSpec web;
  web.proto = "tcp";
  web.port = 80;
  web.target_ip = "10.10.0.20";
  web.target_port = 8080;
  web.inside_zone = "lan";
  const auto loaded = f::policy::AddForward(base, "wan", web)->document;
  f::policy::ForwardSpec sip = web;
  sip.proto = "udp";
  sip.port = 5060;
  sip.target_port = 5060;
  sip.from = "203.0.113.0/24";
  auto cand = f::policy::AddForward(loaded, "wan", sip)->document;
  // Reached from the LAN by the public address too.
  if (hairpin) {
    f::policy::ForwardSpec https = web;
    https.port = 443;
    https.target_port = 443;
    https.hairpin_public = "198.51.100.9";
    cand = f::policy::AddForward(cand, "wan", https)->document;
  }
  cand.insert(cand.find("allow if conntrack"),
              "dnat to 10.10.0.30:25 if pkt.proto == tcp and "
              "pkt.dst_port in [25, 587]\n");
  auto data = PolicyCommon(may_change, true);
  data.update(ForwardsView(cand, loaded));
  data["inside"] = json::array(
      {{{"zone", "lan"}, {"address", "10.10.0.1/24"}}});
  data["view"] = "forwards";
  return data;
}

TEST(ForwardsPage, AHairpinIsSaidOnItsForwardAndAskedInTheSheet) {
  const auto eng = ConsoleEngine();
  const auto html =
      RenderWith(eng, "fw/forwards", ForwardsPage(true, true));
  for (const char* want :
       {"<span class=\"c-sub\" data-hairpin> lan reaches it by "
        "198.51.100.9 too (the server sees that address)</span>",
        "id=\"forward-hairpin\"><input type=\"checkbox\" name=\"hairpin\"",
        "name=\"hairpin_public\" data-w=\"ipv4\""}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  // The hairpin's own statements are not listed as forwards.
  EXPECT_FALSE(Has(html, "pkt.dst_ip == 198.51.100.9"));
}

TEST(ForwardsPage, ListsForwardsByZoneAndChangesThemInASheet) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/forwards", ForwardsPage(true));
  for (const char* want :
       {"<span class=\"c-title\">Forwards</span>",
        "<span>3 in your candidate</span>",
        // The candidate, and the way on, as on every policy page.
        "candidate: 2 edits, not applied", "href=\"/changes/pending\"",
        // One body of rows per zone the forwards arrive on.
        "<tbody data-zone=\"wan\">",
        "data-forward-row=\"wan udp/5060\"",
        "data-forward-row=\"wan tcp/80\"",
        ">10.10.0.20:8080</td>", ">203.0.113.0/24</td>",
        "<span class=\"c-muted\">anyone</span>",
        // What the candidate adds is marked on its row.
        "title=\"Your candidate adds this forward\">candidate</span>",
        // A row is changed in the sheet and removed with a dialog that
        // says it is the candidate that changes.
        "data-forward data-form=\"{&quot;from&quot;:&quot;&quot;,"
        "&quot;hairpin&quot;:false,&quot;hairpin_public&quot;:&quot;&quot;,"
        "&quot;port&quot;:80,",
        "data-post=\"/policy/forwards/edit\" data-body=\"{&quot;op&quot;: "
        "&quot;remove&quot;, &quot;zone&quot;: &quot;wan&quot;, "
        "&quot;proto&quot;: &quot;tcp&quot;, &quot;port&quot;: 80}\"",
        "data-confirm-ok=\"Remove\"",
        "id=\"forward-new\" data-forward data-form=\"{&quot;new&quot;: "
        "true}\"",
        "<dialog class=\"c-sheet\" id=\"forward-sheet\"",
        "name=\"zone\"><option value=\"wan\">wan</option>"
        "<option value=\"lan\">lan</option>",
        "name=\"proto\"><option value=\"tcp\">tcp</option>"
        "<option value=\"udp\">udp</option>",
        "name=\"port\"", "name=\"target\"", "name=\"target_port\"",
        "name=\"from\"",
        "id=\"forward-save\" data-post=\"/policy/forwards/edit\"",
        // Where a target can live is said, not asked.
        "A target is in lan (10.10.0.1/24).",
        // A dnat the form cannot hold is shown as what it is, with why
        // and the way to the editor, and no button that rewrites it.
        "<code data-fwl>dnat to 10.10.0.30:25 if pkt.proto == tcp and "
        "pkt.dst_port in [25, 587]</code>",
        "Not a forward this page changes: its guard is more than a "
        "protocol, a port and a source.",
        "href=\"/policy/editor?line=", "FWL cannot forward a range",
        "einheit-f set forward wan tcp 80 10.10.0.20:8080"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  EXPECT_FALSE(Has(html, "id=\"forwards-empty\""));
  EXPECT_FALSE(Has(html, "\u2014"));
}

TEST(ForwardsPage, AViewerReadsTheListAndIsOfferedNoChange) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/forwards", ForwardsPage(false));
  EXPECT_TRUE(Has(html, "data-forward-row=\"wan tcp/80\""));
  EXPECT_TRUE(Has(html, "data-readonly"));
  for (const char* gone :
       {"id=\"forward-sheet\"", "id=\"forward-new\"", "data-post=",
        "data-forward-remove", "data-form=", "Change or remove"}) {
    EXPECT_FALSE(Has(html, gone)) << gone;
  }
}

TEST(ForwardsPage, APolicyWithNoneSaysSoAndOneZoneSaysWhyNoneCanBe) {
  const auto eng = ConsoleEngine();
  auto data = PolicyCommon(true, false);
  data.update(ForwardsView(
      "zone wan = [wan0]\nzone lan = [lan0]\n\n@xdp(wan)\ndefault drop\n"
      "\n@xdp(lan)\ndefault drop\n",
      ""));
  data["inside"] = json::array();
  data["view"] = "forwards";
  const auto none = RenderWith(eng, "fw/forwards", data);
  EXPECT_TRUE(Has(none, "id=\"forwards-empty\""));
  EXPECT_TRUE(Has(none, "No port forward"));
  EXPECT_TRUE(Has(none, "id=\"forward-new\""));
  EXPECT_TRUE(Has(none, "has a static address in no zone"));
  auto one = PolicyCommon(true, false);
  one.update(ForwardsView("@xdp(eth0)\ndefault drop\n", ""));
  one["inside"] = json::array();
  one["view"] = "forwards";
  const auto single = RenderWith(eng, "fw/forwards", one);
  EXPECT_TRUE(Has(single, "A forward needs two zones with rules"));
  EXPECT_FALSE(Has(single, "id=\"forward-new\""));
}

// What the route adds to a page of the system configuration
// (SystemPageCommon).
auto SystemPage(json data, bool may_change) -> json {
  data["may_system"] = may_change;
  data["system_why"] =
      may_change ? "" : "Your role (viewer) may look and may not change "
                        "anything.";
  data["sys_candidate"] = {{"exists", may_change}, {"dirty", may_change}};
  data["net_pending"] = false;
  data["confd_up"] = true;
  data["confd_error"] = "";
  data["system_file"] = "system.yaml";
  return data;
}

constexpr const char* kServicesLive =
    "addressing: f\n"
    "zones:\n  wan:\n    ipv6: off\n  lan:\n    ipv6: off\n"
    "interfaces:\n"
    "  wan0:\n    mac: \"02:00:00:00:00:10\"\n    address: 192.0.2.2/24\n"
    "    gateway: 192.0.2.1\n    zone: wan\n"
    "  lan0:\n    mac: \"02:00:00:00:00:11\"\n    address: 10.9.0.1/24\n"
    "    zone: lan\n"
    "services:\n"
    "  dns:\n    - zone: lan\n      upstream: [9.9.9.9]\n"
    "  ntp:\n    - zone: lan\n      upstream: [pool.ntp.org]\n"
    "      serve: true\n"
    "routes:\n  - to: 10.20.0.0/16\n    via: 10.9.0.254\n"
    "logging:\n  remote:\n    - host: 192.0.2.5\n";

// The candidate: one more of each.
auto ServicesCandidate() -> std::string {
  std::string doc = kServicesLive;
  for (const json& op : std::vector<json>{
           {{"op", "dns_host"}, {"name", "nas.lab.example"},
            {"address", "10.9.0.7"}},
           {{"op", "route"}, {"to", "10.30.0.0/16"},
            {"via", "10.9.0.253"}},
           {{"op", "log_remote"}, {"host", "logs.example.net"},
            {"port", "6514"}, {"protocol", "tcp"}}}) {
    const auto edit = EditSystem(doc, op, {});
    EXPECT_TRUE(edit.has_value()) << op.dump();
    if (edit) doc = edit->document;
  }
  return doc;
}

// No control that changes anything: what a viewer's page must lack.
auto ExpectReadOnly(const std::string& html, const char* page) -> void {
  for (const char* gone :
       {"data-post=", "<dialog", "data-sheet-fill", "data-form=",
        "data-log-test", "<input"}) {
    EXPECT_FALSE(Has(html, gone)) << page << ": " << gone;
  }
  EXPECT_TRUE(Has(html, "data-readonly")) << page;
}

TEST(DnsPageHtml, ForwardersHostRecordsAndASheetForEach) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(
      eng, "fw/dns",
      SystemPage(DnsPageView(ServicesCandidate(), kServicesLive), true));
  for (const char* want :
       {"<span class=\"c-title\">DNS</span>",
        "1 forwarder &#183; 1 host record",
        "<tr data-forwarder=\"lan\">", "<td>10.9.0.1</td>", "9.9.9.9",
        "data-sheet-fill=\"dns-forwarder-sheet\"",
        "id=\"dns-forwarder-new\"",
        // The zones still free are the ones a new forwarder is offered.
        "<select name=\"zone\" data-key-field><option value=\"wan\">wan"
        "</option></select>",
        "data-body=\"{&quot;op&quot;: &quot;dns&quot;}\"",
        "data-body=\"{&quot;op&quot;: &quot;dns_off&quot;}\"",
        // A host record the candidate adds, changed and removed.
        "<tr data-host=\"nas.lab.example 10.9.0.7\">",
        "title=\"Your candidate adds this\">candidate</span>",
        "&quot;op&quot;: &quot;dns_host_off&quot;, &quot;name&quot;: "
        "&quot;nas.lab.example&quot;",
        "data-body=\"{&quot;op&quot;: &quot;dns_host&quot;}\"",
        "einheit-f set dns host nas.lab.example 10.9.0.7",
        "href=\"/changes/pending\""}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  EXPECT_FALSE(Has(html, "\u2014"));
  ExpectReadOnly(
      RenderWith(eng, "fw/dns",
                 SystemPage(DnsPageView(kServicesLive, kServicesLive),
                            false)),
      "dns");
  // No forwarder, and names kept: both said.
  const auto idle = RenderWith(
      eng, "fw/dns",
      SystemPage(DnsPageView(
                     "zones:\n  lan:\nservices:\n  dns_hosts:\n"
                     "    - name: nas\n      address: 10.9.0.7\n",
                     ""),
                 true));
  EXPECT_TRUE(Has(idle, "No forwarder"));
  EXPECT_TRUE(Has(idle, "id=\"dns-idle\""));
}

TEST(NtpPageHtml, TheServiceAndTheClockApart) {
  const auto eng = ConsoleEngine();
  f::sysconfig::TimeStatus clock;
  clock.trust = f::sysconfig::TimeTrust::kSynchronised;
  clock.max_error_us = 12000;
  clock.wall_seconds = 1796731391;
  clock.detail = "the kernel reports the clock is disciplined";
  const auto data =
      SystemPage(NtpPageView(kServicesLive, kServicesLive, clock), true);
  const auto html = RenderWith(eng, "fw/ntp", data);
  for (const char* want :
       {"<tr data-ntp=\"lan\">", "pool.ntp.org", "yes, on 10.9.0.1",
        "data-sheet-fill=\"ntp-sheet\"",
        "<input type=\"checkbox\" name=\"serve\" value=\"true\">",
        "data-body=\"{&quot;op&quot;: &quot;ntp&quot;}\"",
        "data-body=\"{&quot;op&quot;: &quot;ntp_off&quot;}\"",
        // The clock is read again by itself and is never a form.
        "id=\"ntp-clock\" data-poll=\"/network/ntp/clock\"",
        "data-trust=\"synchronised\"",
        "<span class=\"c-word\" data-state=\"good\">synchronised</span> "
        "within 12 ms",
        "<time data-ts=\"1796731391\"", "einheit-f show time"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  f::sysconfig::TimeStatus none;
  none.trust = f::sysconfig::TimeTrust::kNoTimeSource;
  const auto bad = RenderWith(
      eng, "fw/ntp",
      SystemPage(NtpPageView("zones:\n  lan:\n", "", none), false));
  EXPECT_TRUE(Has(bad, "data-state=\"bad\">no time source</span>"));
  EXPECT_TRUE(Has(bad, "No time source"));
  EXPECT_TRUE(Has(bad, "id=\"ntp-banner\""));
  ExpectReadOnly(bad, "ntp");
  // The fragment the page polls is the clock and nothing of the form.
  const auto part = RenderWith(eng, "fw/ntp_clock", data);
  EXPECT_TRUE(Has(part, "id=\"ntp-clock-facts\""));
  EXPECT_FALSE(Has(part, "<dialog"));
}

TEST(RoutesPageHtml, StaticRoutesGatewaysAndTheKernelsTable) {
  const auto eng = ConsoleEngine();
  const json kernel = json::array(
      {{{"to", "0.0.0.0/0"}, {"via", "192.0.2.1"}, {"dev", "wan0"},
        {"metric", 0}, {"family", 4}, {"up", true}},
       {{"to", "10.9.0.0/24"}, {"via", ""}, {"dev", "lan0"},
        {"metric", 0}, {"family", 4}, {"up", true}}});
  const auto data = SystemPage(
      RoutesPageView(ServicesCandidate(), kServicesLive, kernel, true),
      true);
  const auto html = RenderWith(eng, "fw/routes", data);
  for (const char* want :
       {"2 static &#183; 2 in the kernel",
        "<tr data-route=\"10.20.0.0/16\">",
        "<tr data-route=\"10.30.0.0/16\">", ">worked out</span>",
        "&quot;op&quot;: &quot;route_off&quot;, &quot;to&quot;: "
        "&quot;10.30.0.0/16&quot;",
        // A gateway is a route too, and is changed on its port.
        "<tr data-gateway=\"wan0\">",
        "href=\"/network/interfaces?iface=wan0\"",
        "data-body=\"{&quot;op&quot;: &quot;route&quot;}\"",
        "<option value=\"\">work it out</option><option value=\"wan0\">",
        // The kernel's table: read again by itself, with no control.
        "id=\"routes-kernel\" data-poll=\"/network/routes/kernel\"",
        "<tr data-kernel-route=\"0.0.0.0/0\">",
        "<span class=\"c-muted\">on the link</span>",
        "einheit-f set route 10.20.0.0/16 via 10.9.0.254"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  const auto part = RenderWith(eng, "fw/routes_kernel", data);
  EXPECT_FALSE(Has(part, "data-post"));
  EXPECT_FALSE(Has(part, "<button"));
  // A table that could not be read is not an empty table.
  const auto unread = RenderWith(
      eng, "fw/routes_kernel",
      SystemPage(RoutesPageView(kServicesLive, kServicesLive,
                                json::array(), false),
                 true));
  EXPECT_TRUE(Has(unread, "id=\"routes-kernel-unread\""));
  EXPECT_FALSE(Has(unread, "No routes"));
  ExpectReadOnly(
      RenderWith(eng, "fw/routes",
                 SystemPage(RoutesPageView(kServicesLive, kServicesLive,
                                           kernel, true),
                            false)),
      "routes");
}

TEST(LoggingPageHtml, CollectorsATestForWhatIsAppliedAndASheet) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(
      eng, "fw/logging",
      SystemPage(LoggingPageView(ServicesCandidate(), kServicesLive),
                 true));
  for (const char* want :
       {"2 collectors", "<tr data-log-target=\"192.0.2.5\">",
        "data-state=\"good\">copied to</span>",
        "<tr data-log-target=\"logs.example.net\">",
        "<span class=\"c-muted\">once applied</span>",
        "id=\"log-test\" data-log-test", "id=\"log-test-result\"",
        "data-body=\"{&quot;op&quot;: &quot;log_remote&quot;}\"",
        "&quot;op&quot;: &quot;log_remote_off&quot;, &quot;host&quot;: "
        "&quot;192.0.2.5&quot;",
        "<option value=\"udp\">udp</option><option value=\"tcp\">tcp"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  // Nothing applied: nothing to test, and the page says what that means.
  const auto none = RenderWith(
      eng, "fw/logging",
      SystemPage(LoggingPageView("zones:\n  lan:\n", ""), true));
  EXPECT_TRUE(Has(none, "No collector"));
  EXPECT_FALSE(Has(none, "data-log-test"));
  ExpectReadOnly(
      RenderWith(eng, "fw/logging",
                 SystemPage(LoggingPageView(kServicesLive, kServicesLive),
                            false)),
      "logging");
}

// Settings, Backup as the route assembles it (BackupData).
auto BackupPage(const std::string& role) -> json {
  json data = {{"role", role},
               {"may_download", role != "viewer"},
               {"may_restore", role == "admin"},
               {"most_bytes", kBackupMostBytes},
               {"most_words", "1 MiB"},
               {"policy_file", "rules.fw"},
               {"fd_file", "/etc/f/fd.yaml"}};
  // f-confd did not answer for the stored backups: the page is the
  // download and the restore it always was.
  data["stored"] = BackupsView(json(nullptr), role);
  data["stored"]["error"] = "";
  data = SystemPage(std::move(data), role != "viewer");
  data["candidate"] = {{"exists", false}, {"dirty", false}};
  data["sys_candidate"] = {{"exists", false}, {"dirty", false}};
  return data;
}

TEST(BackupPageHtml, AnAdminTakesOneAndPutsOneBackIntoCandidates) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/backup", BackupPage("admin"));
  for (const char* want :
       {"id=\"backup-download\" href=\"/settings/backup/download\" "
        "download",
        "id=\"restore-file\"", "id=\"restore-stage\" disabled",
        // The file is chosen with the console's own control.
        "class=\"c-file\" data-file", "data-file-choose",
        "</svg>Choose file</button>", "<span>Restore</span>",
        "data-most-bytes=\"1048576\"",
        // It says where a backup goes, and where it does not.
        "nothing is applied from this page",
        "your network candidate", "shown to you and not restored",
        "einheit-f load config box.f-backup",
        "einheit-f save config &gt; box.f-backup"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  // Nothing on the page posts by itself: staging is asked for first.
  EXPECT_FALSE(Has(html, "data-post="));
  EXPECT_FALSE(Has(html, "id=\"restore-candidates\""));
  // With candidates that wait, the way on is there.
  auto waiting = BackupPage("admin");
  waiting["candidate"]["dirty"] = true;
  waiting["sys_candidate"]["dirty"] = true;
  const auto on = RenderWith(eng, "fw/backup", waiting);
  EXPECT_TRUE(Has(on, "id=\"review-network\" href=\"/changes/pending\""));
  EXPECT_TRUE(Has(on, "id=\"review-policy\" href=\"/changes/pending\""));
  EXPECT_TRUE(Has(on, "a network candidate and a policy candidate that "
                      "are not applied"));
}

TEST(BackupPageHtml, AnOperatorTakesOneAndAViewerNeither) {
  const auto eng = ConsoleEngine();
  const auto op = RenderWith(eng, "fw/backup", BackupPage("operator"));
  EXPECT_TRUE(Has(op, "id=\"backup-download\""));
  EXPECT_FALSE(Has(op, "id=\"restore-file\""));
  EXPECT_TRUE(Has(op, "id=\"restore-not-yours\""));
  EXPECT_TRUE(Has(op, "you are signed in as operator"));
  const auto viewer = RenderWith(eng, "fw/backup", BackupPage("viewer"));
  EXPECT_FALSE(Has(viewer, "id=\"backup-download\""));
  EXPECT_FALSE(Has(viewer, "/settings/backup/download"));
  EXPECT_FALSE(Has(viewer, "<input"));
  EXPECT_FALSE(Has(viewer, "id=\"restore-stage\""));
  EXPECT_TRUE(Has(viewer, "id=\"backup-no-download\""));
}

// Network, Diagnostics as the route assembles it (DiagnosticsData).
auto DiagnosticsPage(const std::string& role, bool has_nmap) -> json {
  auto data = NeighboursView(
      ParseIpNeighbours(R"([
        {"dst":"10.9.0.2","dev":"lan0","lladdr":"de:17:b1:98:4c:4c",
         "state":["REACHABLE"]},
        {"dst":"10.9.0.9","dev":"lan0","state":["FAILED"]}])"),
      true, "ip neigh",
      "zones:\n  lan:\ninterfaces:\n  lan0:\n"
      "    mac: \"02:00:00:00:00:11\"\n    address: 10.9.0.1/24\n"
      "    zone: lan\n");
  data["may_run"] = role != "viewer";
  data["may_scan"] = role == "admin";
  data["role"] = role;
  data["tool"] = "dns";
  data["target"] = "10.9.0.2";
  data["url"] = "";
  data["zones"] = {"guests", "lan"};
  data["forwarder"] = "10.9.0.1";
  data["upstreams"] = {"10.9.0.2"};
  data["dns_types"] = DnsTypes();
  data["tools"] = json::array();
  for (const auto& [name, label] :
       std::vector<std::pair<std::string, std::string>>{
           {"ping", "Ping"}, {"trace", "Trace"}, {"dns", "DNS"},
           {"scan", "Scan"}, {"http", "HTTP"}}) {
    data["tools"].push_back(
        {{"name", name}, {"label", label}, {"icon", "bolt"},
         {"title", label}, {"allowed", name != "scan" || role == "admin"},
         {"installed", name != "scan" || has_nmap},
         {"program", name == "scan" ? "nmap" : name},
         {"package", name == "scan" ? "nmap" : name}});
  }
  return data;
}

TEST(DiagnosticsPageHtml, EveryToolHasItsFormAndTheNeighbourTable) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/diagnostics",
                               DiagnosticsPage("admin", true));
  for (const char* want :
       {"data-tool-tab=\"ping\" aria-pressed=\"false\"",
        "data-tool-tab=\"dns\" aria-pressed=\"true\"",
        "data-tool-form=\"ping\" autocomplete=\"off\" hidden",
        "data-tool-form=\"dns\" autocomplete=\"off\">",
        "data-tool-form=\"scan\"", "data-tool-form=\"http\"",
        "data-tool-form=\"trace\"",
        // The address bar's target is in every target field.
        "name=\"target\" data-w=\"host\" placeholder=\"10.0.0.1, or "
        "example.net\" maxlength=\"253\" value=\"10.9.0.2\"",
        "name=\"count\" data-w=\"int\" data-w-min=\"1\" "
        "data-w-max=\"100\"",
        "<option value=\"lan\">lan</option>",
        "<option value=\"forwarder\">the box's forwarder (10.9.0.1)"
        "</option>",
        "<option value=\"10.9.0.2\">upstream 10.9.0.2</option>",
        "<option>CAA</option>", "name=\"compare\" value=\"on\"><span>Compare resolvers",
        "name=\"ports\" data-w=\"port-range\" data-w-list=\"comma\"",
        "name=\"url\"", "id=\"diag-stop\" hidden",
        "data-view=\"raw\"", "id=\"diag-copy\"",
        "<pre class=\"c-pre t-raw\" id=\"diag-output\"",
        "id=\"diag-history\"",
        // The neighbours: read again by themselves, never a form.
        "id=\"diag-neighbours\" data-poll="
        "\"/network/diagnostics/neighbours\"",
        "<tr data-neighbour=\"10.9.0.2\">", "de:17:b1:98:4c:4c",
        "<td>lan</td>", "data-state=\"good\">reachable</span>",
        "<span class=\"c-muted\">no answer</span>",
        "data-state=\"bad\">failed</span>",
        // Each neighbour's row actions fill in the form; an admin may
        // scan it.
        "href=\"/network/diagnostics?tool=ping&amp;target=10.9.0.2\"",
        "href=\"/network/diagnostics?tool=trace&amp;target=10.9.0.2\"",
        "href=\"/network/diagnostics?tool=scan&amp;target=10.9.0.2\"",
        "2 neighbours, from ip neigh"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  // The page holds no command line: what runs is decided on the box.
  EXPECT_FALSE(Has(html, "data-post="));
  EXPECT_FALSE(Has(html, "data-missing="));
  // A box without nmap says which package holds it, and its Run is off.
  const auto bare = RenderWith(eng, "fw/diagnostics",
                               DiagnosticsPage("admin", false));
  EXPECT_TRUE(Has(bare, "data-missing=\"scan\""));
  EXPECT_TRUE(Has(bare, "nmap is not installed on this box: the package "
                        "nmap holds it."));
}

TEST(DiagnosticsPageHtml, AnOperatorDoesNotScan) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/diagnostics",
                               DiagnosticsPage("operator", true));
  EXPECT_TRUE(Has(html, "data-tool-tab=\"scan\" aria-pressed=\"false\" "
                        "hidden"));
  EXPECT_FALSE(Has(html, "data-tool-form=\"scan\""));
  EXPECT_FALSE(Has(html, "tool=scan&amp;"));
  EXPECT_TRUE(Has(html, "tool=ping&amp;target=10.9.0.2"));
}

TEST(DiagnosticsPageHtml, AViewerReadsTheNeighboursAndRunsNothing) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/diagnostics",
                               DiagnosticsPage("viewer", true));
  EXPECT_TRUE(Has(html, "id=\"diag-not-yours\""));
  EXPECT_TRUE(Has(html, "You are signed in as viewer"));
  EXPECT_TRUE(Has(html, "<tr data-neighbour=\"10.9.0.2\">"));
  for (const char* gone :
       {"<form", "<input", "<select", "data-tool-run", "id=\"diag-output\"",
        "id=\"diag-history\"", "tool=ping&amp;"}) {
    EXPECT_FALSE(Has(html, gone)) << gone;
  }
  // A table that could not be read is not an empty one.
  auto unread = DiagnosticsPage("viewer", true);
  unread.update(NeighboursView(json::array(), false, "", ""));
  const auto part =
      RenderWith(eng, "fw/diagnostics_neighbours", unread);
  EXPECT_TRUE(Has(part, "id=\"neigh-unread\""));
  EXPECT_FALSE(Has(part, "No neighbours"));
}

TEST(TablesPage, AViewerReadsAndIsOfferedNothing) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/tables", TablesPage(false, false));
  EXPECT_TRUE(Has(html, "data-table=\"blocked\""));
  EXPECT_TRUE(Has(html, "10.9.0.66"));
  for (const char* gone :
       {"id=\"table-new\"", "id=\"table-edit\"", "id=\"table-delete\"",
        "data-entries=", "id=\"entry-one\"", "id=\"entries-step\""}) {
    EXPECT_FALSE(Has(html, gone)) << gone;
  }
  EXPECT_TRUE(Has(html, "Your role may look at the entries"));
}

// A review as the route assembles it from PolicyChanges::Review.
auto ReviewPage(bool compiles, const std::string& tests) -> json {
  auto data = PolicyCommon(true, true);
  data["steps"] = json::array(
      {{{"n", 1}, {"title", "Candidate"}, {"note", "2 edits"},
        {"state", "done"}},
       {{"n", 2}, {"title", "Check"},
        {"note", compiles ? "fwl check ok" : "1 problem(s)"},
        {"state", compiles ? "done" : "fail"}}});
  data["diff"] = {
      {"same", false}, {"added", 1}, {"removed", 1},
      {"rows",
       json::array(
           {{{"kind", "ctx"}, {"a", 8}, {"b", 8}, {"text", "@xdp(wan)"}},
            {{"kind", "del"}, {"a", 9}, {"b", 0},
             {"text", "allow if pkt.proto == icmp"}},
            {{"kind", "add"}, {"a", 0}, {"b", 9},
             {"text", "allow if a < b # <script>x</script>"}},
            {{"kind", "gap"}, {"a", 0}, {"b", 0}, {"text", ""}}})}};
  data["check"] = {
      {"ok", compiles},
      {"diagnostics",
       compiles ? json::array()
                : json::array({{{"line", 9}, {"col", 10},
                                {"severity", "error"},
                                {"message", "`pkt.dst_prt` is not a field "
                                            "(did you mean `pkt.dst_port`?)"},
                                {"suggestions", {"pkt.dst_port"}}}})}};
  data["test"] = {
      {"state", tests}, {"passed", 1}, {"total", 2}, {"raw", ""},
      {"cases",
       tests == "none" || tests == "skipped"
           ? json::array()
           : json::array(
                 {{{"file", "ssh.pkt"}, {"name", "SSH reaches the box"},
                   {"pass", true}, {"detail", ""}},
                  {{"file", "telnet.pkt"}, {"name", "telnet does not"},
                   {"pass", false},
                   {"detail", "interpreter: expected allow, got drop"}}})}};
  const bool ok = compiles && tests != "fail";
  data["can_apply"] = ok;
  data["why_not"] = ok ? "" : (compiles ? "the candidate fails its tests"
                                        : "the candidate does not compile");
  data["stale"] = false;
  data["dirty"] = true;
  data["edits"] = json::array({"add to wan: allow if pkt.proto == icmp"});
  // A box with no change rules set.
  const f::sysconfig::ChangeRules rules;
  data["windows"] = WindowOptions(rules);
  data["needs"] = {{"ack", false}, {"comment", false}, {"reason", false}};
  data["tests_off"] = false;
  data["default_minutes"] = rules.confirm_default;
  return data;
}

TEST(ChangePage, AnUnconfirmedChangeOffersThreeThingsAndRefreshesItself) {
  const auto eng = ConsoleEngine();
  auto data = ReviewPage(true, "pass");
  data["id"] = "6b15-abc";
  data["state"] = "unconfirmed";
  data["unconfirmed"] = true;
  data["summary"] = "add to wan: allow tcp 8443";
  data["left"] = "4:12";
  data["default_minutes"] = 5;
  data["impact"] = json::array(
      {{{"k", "ports armed"}, {"v", "3 of 3"}, {"state", "good"}},
       {{"k", "fd"}, {"v", "not answering"}, {"state", "bad"}}});
  data["session"] = "alive: this page was just served to 192.0.2.7";
  data["meta"] = json::array({{{"k", "by"}, {"v", "ada, from 192.0.2.7"}}});
  data["events"] = json::array(
      {{{"when", "14:02:11"}, {"when_s", 1700000000}, {"who", "ada"},
        {"what", "applied"}}});
  data["window_min"] = 5;
  const auto html = RenderWith(eng, "fw/change", data);
  for (const char* want :
       {"Change 6b15-abc", "id=\"change-state\">unconfirmed<",
        "data-post=\"/policy/confirm\"", "data-post=\"/policy/revert\"",
        "data-post=\"/policy/extend\"",
        "data-poll=\"/policy/changes/6b15-abc?part=live\"",
        "<dt>ports armed</dt>", "class=\"c-bad\">not answering",
        "alive: this page was just served to 192.0.2.7",
        "ada, from 192.0.2.7", "applied"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  // Over: nothing left to do about it, and nothing to refresh.
  data["state"] = "expired";
  data["unconfirmed"] = false;
  data["impact"] = json::array();
  const auto over = RenderWith(eng, "fw/change", data);
  EXPECT_FALSE(Has(over, "data-post=\"/policy/confirm\""));
  EXPECT_FALSE(Has(over, "data-poll="));
  EXPECT_TRUE(Has(over, "no longer in the packet path"));
  // A viewer watches an unconfirmed change and is offered nothing.
  data["state"] = "unconfirmed";
  data["unconfirmed"] = true;
  data["may_change"] = false;
  EXPECT_FALSE(Has(RenderWith(eng, "fw/change", data), "data-post="));
}

TEST(ChangesPage, TheRecordSaysWhoFromWhereAndWhat) {
  const auto eng = ConsoleEngine();
  auto data = PolicyCommon(true, false);
  data["pending_id"] = "";
  data["rows"] = json::array(
      {{{"when", "14:07"}, {"when_s", 1700000300}, {"who", "fd"},
        {"from", ""},
        {"action", "expired"}, {"state", "warn"},
        {"summary", "add to wan: allow tcp 8444"}, {"id", "c2"}},
       {{"when", "14:02"}, {"when_s", 1700000000}, {"who", "ada"},
        {"from", "192.0.2.7"},
        {"action", "table forget"}, {"state", "info"},
        {"summary", "banned 203.0.113.9"}, {"id", ""}}});
  const auto html = RenderWith(eng, "fw/changes", data);
  for (const char* want :
       {">ada<", ">192.0.2.7<", ">expired<", ">table forget<",
        "banned 203.0.113.9", "href=\"/policy/changes/c2\"",
        // A moment is epoch seconds for the console to write the
        // user's way, with the box's clock inside for no script.
        "<time data-ts=\"1700000300\" data-ts-form=\"time\">14:07</time>"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  data["rows"] = json::array();
  EXPECT_TRUE(Has(RenderWith(eng, "fw/changes", data), "No change yet"));
}

TEST(EditorPage, TheSourceIsTextAndTheEditorIsToldWhatItMayDo) {
  const auto eng = ConsoleEngine();
  auto data = PolicyCommon(true, false);
  data["text"] = "allow if a < b  # </textarea><script>x</script>\n";
  data["tests_json"] =
      json::array({{{"name", "ssh.pkt"}, {"text", "name: \"x\"\n"}}}).dump();
  data["test_count"] = 1;
  data["line"] = "12";
  const auto html = RenderWith(eng, "fw/editor", data);
  for (const char* want :
       {"id=\"fwl-editor\" data-may-change=\"true\"",
        "data-file=\"rules.fw\"", "data-line=\"12\"",
        "id=\"diagnostics\"", "id=\"outline\"", "id=\"run-tests\"",
        "id=\"new-test\"", "1 file<",
        // The policy and the tests reach the script escaped.
        "&lt;/textarea&gt;&lt;script&gt;x",
        "data-tests=\"[{&quot;name&quot;:&quot;ssh.pkt&quot;"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  EXPECT_FALSE(Has(html, "<script>x"));
  auto viewer = PolicyCommon(false, false);
  viewer["text"] = "x\n";
  viewer["tests_json"] = "[]";
  viewer["test_count"] = 0;
  viewer["line"] = "";
  const auto ro = RenderWith(eng, "fw/editor", viewer);
  EXPECT_TRUE(Has(ro, "data-may-change=\"false\""));
  EXPECT_FALSE(Has(ro, "id=\"new-test\""));
  EXPECT_TRUE(Has(ro, "data-readonly"));
}

TEST(DropsPage, AnInspectorOffersWhatTheCallerMayDoAndSaysWhatIsImmediate) {
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{});
  Sample(&c);
  auto data = c.DropInspect(1);
  data.erase("code_html");
  data["can_act"] = true;
  data["allow_href"] = "/policy/rules?zone=wan&action=allow&proto=tcp";
  data["allow_editor_href"] = "";
  data["can_forget"] = true;
  data["forget_table"] = "banned";
  const auto html = RenderWith(eng, "fw/drop_inspect", data);
  for (const char* want :
       {"data-action=\"allow\"", "data-action=\"forget\"",
        "data-post=\"/traffic/forget\"",
        "&quot;table&quot;: &quot;banned&quot;",
        "at once. A table write is not a policy change",
        "Lifting a ban is immediate.",
        "checked, tested and applied with a confirm window"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  data["can_act"] = false;
  EXPECT_FALSE(Has(RenderWith(eng, "fw/drop_inspect", data), "data-post="));
}

TEST(AuthPages, TheLoginFormInTheConsolesIdentity) {
  const auto eng = ConsoleEngine();
  const json base = {{"product", "f firewall"},
                     {"error", "Wrong user name or password."},
                     {"kind", "credentials"},
                     {"next", "/traffic/drops"},
                     {"user", ""},
                     {"csrf", "abc123"},
                     {"host", "fw-edge-01"},
                     {"version", "f 0.15.1"},
                     {"state_text", ""}};
  const auto html = RenderWith(eng, "auth/login", base);
  for (const char* want :
       {"name=\"csrf\" value=\"abc123\"", "name=\"password\"",
        "name=\"next\" value=\"/traffic/drops\"",
        "Wrong user name or password.", "data-kind=\"credentials\"",
        "/assets/console/console.css", "/brand/lockup-dark.svg",
        "/brand/lockup-light.svg", "method=\"post\" action=\"/login\"",
        "<title>Log in · fw-edge-01</title>", "f 0.15.1", "id=\"reveal\"",
        "Caps Lock is on", "autocomplete=\"current-password\"",
        "prefers-color-scheme"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  // The lockup heads the card; the box's name is in the title only,
  // and the form says nothing a login form need not say.
  EXPECT_TRUE(Has(html, "<main class=\"c-auth-card\""));
  EXPECT_LT(html.find("<main class=\"c-auth-card\""),
            html.find("/brand/lockup-dark.svg"));
  EXPECT_FALSE(Has(html, "einheit f on"));
  EXPECT_FALSE(Has(html, "The dashboard of this firewall"));
  EXPECT_FALSE(Has(html, "c-auth-head"));
  // Nothing is fetched from anywhere but this box.
  EXPECT_FALSE(Has(html, "http://"));
  EXPECT_FALSE(Has(html, "https://"));
  // A healthy box has no state line.
  EXPECT_FALSE(Has(html, "c-auth-state"));

  auto down = base;
  down["error"] = "";
  down["kind"] = "";
  down["state_text"] = "The firewall daemon is not answering.";
  const auto warned = RenderWith(eng, "auth/login", down);
  EXPECT_TRUE(Has(warned, "c-auth-state"));
  EXPECT_TRUE(Has(warned, "The firewall daemon is not answering."));
  EXPECT_FALSE(Has(warned, "c-auth-msg"));

  auto expired = base;
  expired["error"] = "Your session ended. Log in again.";
  expired["kind"] = "expired";
  EXPECT_TRUE(Has(RenderWith(eng, "auth/login", expired),
                  "c-auth-msg\" role=\"alert\" data-kind=\"expired\""));

  // What the gate alone supplies is enough: no host, no kind.
  const auto bare = RenderWith(eng, "auth/login",
                               json{{"product", "f firewall"},
                                    {"error", ""},
                                    {"next", "/"},
                                    {"user", ""},
                                    {"csrf", "t"}});
  EXPECT_TRUE(Has(bare, "name=\"csrf\" value=\"t\""));
}

TEST(AuthPages, TheSetupPageSaysHowToMakeTheFirstAccount) {
  const auto eng = ConsoleEngine();
  const auto setup = RenderWith(
      eng, "auth/setup",
      json{{"product", "f firewall"}, {"unreadable", false},
           {"detail", ""}, {"host", "fw-edge-01"},
           {"password_rule", "10 characters or more"},
           {"command", "sudo einheit-f set ui user <name> role admin"}});
  EXPECT_TRUE(Has(setup, "sudo einheit-f set ui user &lt;name&gt; role "
                         "admin"));
  EXPECT_TRUE(Has(setup, "Create the first account"));
  EXPECT_TRUE(Has(setup, "10 characters or more"));
  EXPECT_TRUE(Has(setup, "fw-edge-01"));
  EXPECT_FALSE(Has(setup, "<form"));
  const auto broken = RenderWith(
      eng, "auth/setup",
      json{{"product", "f firewall"}, {"unreadable", true},
           {"detail", "line 3: not name:role:hash"},
           {"command", "sudo einheit-f set ui user <name> role admin"}});
  EXPECT_TRUE(Has(broken, "The account file cannot be read"));
  EXPECT_TRUE(Has(broken, "line 3: not name:role:hash"));
}

// Network, Interfaces as the route assembles it (InterfacesData).
auto InterfacesPage(bool may_change, const std::string& selected) -> json {
  InterfacesInput in;
  KernelIface wan{.name = "eth0", .mac = "02:00:00:00:00:10",
                  .operstate = "up", .speed_mbps = 10000, .mtu = 1500,
                  .admin_up = true, .kind = "port", .parent = "",
                  .vlan = 0, .addresses = {"203.0.113.2/24"}};
  KernelIface lan{.name = "eth1", .mac = "02:00:00:00:00:11",
                  .operstate = "up", .speed_mbps = 1000, .mtu = 1500,
                  .admin_up = true, .kind = "port", .parent = "",
                  .vlan = 0, .addresses = {"10.0.0.1/24"}};
  KernelIface vlan{.name = "eth1.120", .mac = "02:00:00:00:00:11",
                   .operstate = "up", .speed_mbps = 1000, .mtu = 1500,
                   .admin_up = true, .kind = "vlan", .parent = "eth1",
                   .vlan = 120, .addresses = {}};
  in.kernel = {wan, lan, vlan};
  in.system_text =
      "addressing: f\nzones:\n  wan:\n    ipv6: off\n  office:\n"
      "    ipv6: off\ninterfaces:\n"
      "  eth0:\n    mac: \"02:00:00:00:00:10\"\n    addressing: external\n"
      "    zone: wan\n"
      "  eth1:\n    mac: \"02:00:00:00:00:11\"\n    address: 10.0.0.1/24\n"
      "    zone: office\n"
      "  eth1.120:\n    vlan: 120\n    parent: eth1\n";
  in.system_live = in.system_text;
  in.policy_zones =
      ReadPolicyZones("zone wan = [eth0]\nzone lan = [eth1]\n");
  in.policy_live = in.policy_zones;
  in.session = SessionInterface("10.0.0.77", in.kernel);
  const auto view = InterfacesView(in);
  auto data = PolicyCommon(may_change, false);
  data["rows"] = view["rows"];
  data["counts"] = view["counts"];
  data["system"] = view["system"];
  data["zones_json"] = view["zones"].dump();
  data["sys_zones_json"] = view["sys_zones"].dump();
  data["has_zones"] = true;
  data["has_sys_zones"] = true;
  data["may_policy"] = may_change;
  data["may_system"] = may_change;
  data["system_why"] = may_change ? "" : "Your role (viewer) may look and "
                                         "may not change anything.";
  data["sys_candidate"] = {{"exists", may_change}, {"dirty", may_change}};
  data["session"] = {{"known", true}, {"iface", "eth1"},
                     {"words", in.session.words}};
  data["net_pending"] = false;
  data["confd_up"] = true;
  data["confd_error"] = "";
  data["system_file"] = "system.yaml";
  data["iface"] = selected;
  data["has_sel"] = false;
  for (const auto& r : view["rows"]) {
    if (r.value("name", "") != selected) continue;
    data["sel"] = r;
    data["has_sel"] = true;
  }
  return data;
}

TEST(InterfacesPage, EveryPortIsARowThatFiltersSortsGroupsAndSelects) {
  const auto eng = ConsoleEngine();
  const auto html =
      RenderWith(eng, "fw/interfaces", InterfacesPage(true, ""));
  for (const char* want :
       {"id=\"if-table\" data-rows data-rows-filter=\"#if-filter\"",
        "data-page-size=\"100\"", "id=\"if-range\" data-rows-range",
        "data-pick-all", "data-pick value=\"eth0\"",
        // A VLAN is under its port, found by its id, and not ticked:
        // the firewall does not filter on it.
        "data-row=\"eth1.120\" data-name=\"eth1.120\" data-parent=\"eth1\"",
        "data-toggle-children=\"eth1\"", "vlan 120",
        // The port the session arrives on says so, in the row and on
        // top of the page.
        "data-session=\"true\"", ">your session<", "arrives on eth1",
        "data-inspect-url=\"/network/interfaces/detail\"",
        "id=\"bulk-zone\" data-picker", "id=\"bulk-assign\"",
        "id=\"review-network\" href=\"/changes/pending\"",
        "<th data-sort=\"text\">Interface</th>"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  EXPECT_FALSE(Has(html, "data-pick value=\"eth1.120\""));
  EXPECT_FALSE(Has(html, "data-readonly"));
}

TEST(InterfacesPage, AViewerSeesThePortsAndNoWayToChangeThem) {
  const auto eng = ConsoleEngine();
  const auto html =
      RenderWith(eng, "fw/interfaces", InterfacesPage(false, ""));
  EXPECT_TRUE(Has(html, "data-row=\"eth0\""));
  EXPECT_TRUE(Has(html, "data-readonly"));
  for (const char* gone : {"data-pick", "id=\"if-bulk\"", "id=\"if-range\"",
                           "href=\"/changes/pending\""}) {
    EXPECT_FALSE(Has(html, gone)) << gone;
  }
  const auto detail = RenderWith(eng, "fw/interface_detail",
                                 InterfacesPage(false, "eth1"));
  EXPECT_TRUE(Has(detail, "data-iface=\"eth1\""));
  EXPECT_FALSE(Has(detail, "data-post="));
}

TEST(InterfacesPage, AFeatureThatIsOffHasNoFormNoHintAndNoCliLine) {
  const auto eng = ConsoleEngine();
  auto data = InterfacesPage(true, "eth1");
  const auto all = RenderWith(eng, "fw/interface_detail", data);
  for (const char* there :
       {"id=\"detail-address\"", "id=\"detail-syszone\"",
        "id=\"detail-not-here\"", "einheit-f set address"}) {
    EXPECT_TRUE(Has(all, there)) << there;
  }
  // A host firewall: f addresses no port and has no VLANs.
  data["allow"] = ConsoleAllowJson(
      ::f::sysconfig::ParseFeatures("profile: host\n", "test"));
  const auto host = RenderWith(eng, "fw/interface_detail", data);
  for (const char* gone :
       {"id=\"detail-address\"", "id=\"detail-vlan\"",
        "id=\"detail-not-here\"", "einheit-f set address",
        "einheit-f set mtu", "einheit-f set vlan"}) {
    EXPECT_FALSE(Has(host, gone)) << gone;
  }
  // The port itself is still shown.
  EXPECT_TRUE(Has(host, "data-iface=\"eth1\""));
  // policy-edit off: Tables has no way to the builder or the editor.
  auto tables = TablesPage(true, false);
  tables["allow"] = ConsoleAllowJson(::f::sysconfig::ParseFeatures(
      "features:\n  policy-edit: off\n", "test"));
  const auto ro = RenderWith(eng, "fw/tables", tables);
  for (const char* gone :
       {"href=\"/policy/rules", "href=\"/policy/editor\"",
        "href=\"/changes/pending\""}) {
    EXPECT_FALSE(Has(ro, gone)) << gone;
  }
  EXPECT_TRUE(Has(ro, ">rule 3<"));
}

TEST(InterfacesPage, ThePortsPanelSaysWhichDocumentEachChangeIsIn) {
  const auto eng = ConsoleEngine();
  const auto lan = RenderWith(eng, "fw/interface_detail",
                              InterfacesPage(true, "eth1"));
  for (const char* want :
       {// It is the session's port, and says what that means.
        "id=\"detail-session\"", "arrives on eth1",
        // The zone is policy, through the policy candidate.
        "data-post=\"/network/zone\"", "&quot;op&quot;: &quot;assign&quot;",
        "einheit-f reload firewall confirmed 5",
        // The address and the service zone are the system
        // configuration, through f-confd.
        "data-post=\"/network/edit\"", "&quot;op&quot;: &quot;address&quot;",
        "name=\"mode\" data-address-mode", "value=\"10.0.0.1/24\"",
        // A static port's gateway is a field of the same form.
        "data-address-static><span>Gateway<small class=\"c-fld-q\">"
        "optional</small></span>",
        // Names are a word or two; the first of the form is the
        // kind of address, not a sentence about it.
        "<span>Address type</span>",
        // Typed fields (einheit-ui's widgets.js): what each takes is
        // said in the markup, and judged where it is typed.
        "data-w=\"cidr\" placeholder=\"10.0.0.1/24\"",
        "data-w=\"ipv4\" placeholder=\"none\"",
        "name=\"name\" data-w=\"ifname\"",
        "name=\"id\" data-w=\"int\" data-w-min=\"1\" "
        "data-w-max=\"4094\"",
        "name=\"gateway\" value=\"\"", "einheit-f set gateway eth1",
        "einheit-f set address eth1", "einheit-f set interface zone eth1",
        "&quot;op&quot;: &quot;vlan&quot;, &quot;parent&quot;: "
        "&quot;eth1&quot;",
        // And what is not offered is named, with why.
        "id=\"detail-not-here\"", "einheit-f set mtu"}) {
    EXPECT_TRUE(Has(lan, want)) << want;
  }
  // With fd silent the dock says so where the attach word would be,
  // and does not leave the line out.
  auto silent = InterfacesPage(true, "eth1");
  silent["sel"]["attach"] = "";
  silent["sel"]["attach_unknown"] = "fd is not answering";
  const auto quiet = RenderWith(eng, "fw/interface_detail", silent);
  EXPECT_TRUE(Has(quiet, "id=\"detail-fd-silent\""));
  EXPECT_TRUE(Has(quiet, "not known: fd is not answering (fd is not "
                         "answering). That is not the same as no program"));
  EXPECT_FALSE(Has(lan, "id=\"detail-fd-silent\""));
  // A port the host addresses has no address form, and says why.
  const auto wan = RenderWith(eng, "fw/interface_detail",
                              InterfacesPage(true, "eth0"));
  EXPECT_TRUE(Has(wan, "id=\"detail-external\""));
  EXPECT_FALSE(Has(wan, "id=\"detail-address\""));
  // A VLAN is not put in a policy zone, and is told where its rules go.
  const auto vlan = RenderWith(eng, "fw/interface_detail",
                               InterfacesPage(true, "eth1.120"));
  EXPECT_TRUE(Has(vlan, "id=\"detail-policy-why\""));
  EXPECT_TRUE(Has(vlan, "pkt.vlan_id == 120"));
  EXPECT_FALSE(Has(vlan, "data-post=\"/network/zone\""));
  EXPECT_FALSE(Has(vlan, "id=\"detail-vlan\""));
  const auto none = RenderWith(eng, "fw/interface_detail",
                               InterfacesPage(true, "eth77"));
  EXPECT_TRUE(Has(none, "No such interface"));
}

// -- Network, DHCP ---------------------------------------------------------

constexpr const char* kDhcpYaml = R"(zones:
  wan:
  lan:
interfaces:
  wan0:
    mac: "52:54:00:aa:bb:01"
    address: dhcp
    zone: wan
  lan0:
    mac: "52:54:00:aa:bb:02"
    address: 10.9.0.1/24
    zone: lan
services:
  dhcp:
    - zone: lan
      range: 10.9.0.100-10.9.0.150
      static_only: true
      reservations:
        - mac: "aa:bb:cc:dd:ee:01"
          address: 10.9.0.50
          hostname: bench-1
)";

// The page as the adapter hands it to the template.
auto DhcpPage(bool may_change, bool with_leases) -> json {
  DhcpPageInput in;
  in.system_text = kDhcpYaml;
  in.system_live = kDhcpYaml;
  in.now_s = 1000;
  in.report.lease_path = "/var/lib/f/dnsmasq.leases";
  if (with_leases) {
    ::f::lease::Device held;
    held.mac = "aa:bb:cc:dd:ee:01";
    held.address = "10.9.0.50";
    held.hostname = "bench-1";
    held.zone = "lan";
    held.expiry = 2800;
    held.active = true;
    ::f::lease::Device loose = held;
    loose.mac = "aa:bb:cc:dd:ee:09";
    loose.address = "10.9.0.117";
    // A name is whatever the device sent.
    loose.hostname = "<b>x\"y";
    in.report.devices = {held, loose};
  } else {
    in.report.leases = ::f::lease::LeaseAvailability::kUnreadable;
    in.report.detail = "Permission denied";
  }
  UplinkLease up;
  up.iface = "wan0";
  up.zone = "wan";
  up.readable = true;
  up.leased = true;
  up.address = "192.0.2.110/24";
  up.gateway = "192.0.2.1";
  up.server = "192.0.2.1";
  up.dns = {"192.0.2.53"};
  up.held_s = 20;
  up.left_s = 100;
  up.renew_in_s = 40;
  in.uplinks = {up};
  auto data = DhcpPageView(in);
  data["may_system"] = may_change;
  data["system_why"] = may_change ? "" : "Your role (viewer) may look "
                                         "and may not change anything.";
  data["sys_candidate"] = {{"dirty", true}};
  data["net_pending"] = false;
  data["confd_up"] = true;
  data["confd_error"] = "";
  data["system_file"] = "system.yaml";
  return data;
}

TEST(DhcpPageHtml, ServersReservationsAndTheUplinksOwnLease) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/dhcp", DhcpPage(true, true));
  for (const char* want :
       {"data-server=\"lan\"", ">reserved only<",
        "gateway 10.9.0.1 (this box), no DNS server",
        "data-reservation=\"aa:bb:cc:dd:ee:01\"", ">holds it<",
        // Who holds a lease is a page of its own, and the count leads
        // there.
        "<a href=\"/traffic/leases\" id=\"dhcp-to-leases\">",
        // Every change is an edit of the candidate, by the same route.
        "data-post=\"/network/edit\"", "op&quot;: &quot;dhcp&quot;",
        "op&quot;: &quot;reservation_off&quot;",
        "id=\"review-network\" href=\"/changes/pending\"",
        "<dialog class=\"c-sheet\" id=\"dhcp-server-sheet\"",
        "<dialog class=\"c-sheet\" id=\"dhcp-reservation-sheet\"",
        // What this box was leased where it is the client.
        "data-uplink=\"wan0\"", "192.0.2.110/24", "in 1m", "in 40s",
        // The CLI that does the same is said.
        "einheit-f set dhcp lan"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  EXPECT_FALSE(Has(html, "data-lease="));
  EXPECT_FALSE(Has(html, "data-poll=\"/network/dhcp/leases\""));
  EXPECT_FALSE(Has(html, "data-readonly"));
  // No em dash (U+2014) in what the console says.
  EXPECT_FALSE(Has(html, "\xe2\x80\x94"));
}

TEST(DhcpPageHtml, AViewerReadsItAndIsOfferedNoChange) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/dhcp", DhcpPage(false, true));
  EXPECT_TRUE(Has(html, "data-server=\"lan\""));
  EXPECT_TRUE(Has(html, "data-readonly"));
  for (const char* gone :
       {"data-post=", "data-dhcp-server", "data-dhcp-reservation",
        "data-dhcp-reserve", "<dialog"}) {
    EXPECT_FALSE(Has(html, gone)) << gone;
  }
}

// Traffic, Leases, as it is drawn: a lease that is held, one that is
// gone, the actions an operator has and a viewer has not, the cards a
// phone gets, and a lease file that cannot be read.
auto LeasesData(const std::string& role) -> json {
  LeasesPageInput in;
  in.now_s = 10000;
  ::f::lease::Device a;
  a.mac = "52:54:00:00:00:01";
  a.address = "10.9.0.50";
  a.hostname = "<b>alpha";
  a.zone = "lan";
  a.active = true;
  a.expiry = 12000;
  a.first_seen = 9000;
  ::f::lease::Device g = a;
  g.mac = "52:54:00:00:00:02";
  g.address = "10.9.0.51";
  g.hostname = "bravo";
  g.active = false;
  in.report.devices = {a, g};
  in.system_text = kDhcpYaml;
  in.may_system = role != "viewer";
  in.neighbours = json::parse(
      R"([{"address": "10.9.0.50", "mac": "52:54:00:00:00:01",
           "dev": "lan0", "state": "reachable"}])");
  in.neighbours_read = true;
  in.source = "inotify";
  auto data = LeasesPageView(in);
  data["role"] = role;
  data["zones_json"] = "[]";
  data["history"] = {{"events", json::array()}, {"error", ""}};
  return data;
}

TEST(LeasesPageHtml, HeldAndGoneLeasesWithWhatAnOperatorMayDo) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/leases", LeasesData("operator"));
  for (const char* want :
       {"<span class=\"c-title\">Leases</span>",
        "<span class=\"c-note\" id=\"leases-count\"><span class=\"c-num\" "
        "data-n=\"1\">1</span> held &#183; <span class=\"c-num\" "
        "data-n=\"1\">1</span> gone",
        "data-seg=\"state\"", "data-value=\"offline\">offline</button>",
        "data-seg=\"new\"", "data-value=\"1h\">new, 1h</button>",
        "type=\"search\" data-filter",
        // Live: fetched when told, every few seconds besides, rows lit
        // up when they change, j, k and Enter.
        "id=\"leases-rows\" data-poll=\"/traffic/leases/rows\" "
        "data-poll-ms=\"5000\" data-flash",
        "data-keys data-inspect-url=\"/traffic/leases/inspect\"",
        "<i id=\"leases-tick\" hidden></i>",
        "id=\"lease-events\" data-poll=\"/traffic/leases/history\"",
        // A phone gets cards.
        "class=\"c-table c-table-cards\" id=\"leases-table\"",
        "<td data-label=\"MAC\">52:54:00:00:00:01</td>",
        "data-sig=\"10.9.0.50|", "data-state=\"active\"",
        "data-state=\"expired\"",
        "<span data-expires=\"12000\">33m 20s</span>",
        "<span class=\"c-word\" data-state=\"good\">yes</span>",
        // A held lease's actions, a gone one has no Make static.
        "href=\"/network/dhcp?reserve=52:54:00:00:00:01&amp;address="
        "10.9.0.50&amp;hostname=\" data-lease-act=\"reserve\"",
        "data-lease-act=\"copy\"",
        "href=\"/network/diagnostics?tool=ping&amp;target=10.9.0.50\" "
        "data-lease-act=\"ping\"",
        "href=\"/traffic/connections?q=10.9.0.50\"",
        "href=\"/traffic/drops?src=10.9.0.50\"",
        // No maker list on this box is said, not hidden.
        "Debian's ieee-data package), so there is no Maker column",
        "the moment the server writes it",
        "einheit-f show leases", "href=\"/network/dhcp\">DHCP</a>"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  EXPECT_EQ(html.find("data-lease-act=\"reserve\""),
            html.rfind("data-lease-act=\"reserve\""));
  // A device's name is text.
  EXPECT_FALSE(Has(html, "<b>alpha"));
  EXPECT_TRUE(Has(html, "&lt;b&gt;alpha"));
  EXPECT_FALSE(Has(html, "\xe2\x80\x94"));
}

TEST(LeasesPageHtml, TheMakerColumnIsThereWhereTheBoxHasTheList) {
  const auto eng = ConsoleEngine();
  auto without = LeasesData("operator");
  EXPECT_FALSE(Has(RenderWith(eng, "fw/leases_rows", without), ">Maker<"));
  without["vendors_known"] = true;
  without["rows"][0]["vendor"] = "QEMU virtual NIC";
  const auto with = RenderWith(eng, "fw/leases_rows", without);
  EXPECT_TRUE(Has(with, ">Maker</th>"));
  EXPECT_TRUE(Has(with, "<td data-label=\"Maker\">QEMU virtual NIC</td>"));
}

TEST(LeasesPageHtml, AViewerSeesEveryLeaseAndNoAction) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/leases_rows", LeasesData("viewer"));
  EXPECT_TRUE(Has(html, "data-lease=\"52:54:00:00:00:01\""));
  EXPECT_TRUE(Has(html, "data-lease=\"52:54:00:00:00:02\""));
  EXPECT_FALSE(Has(html, "data-lease-act"));
  EXPECT_FALSE(Has(html, "Actions"));
}

TEST(LeasesPageHtml, ALeaseFileThatCannotBeReadIsNotDrawnAsNoLeases) {
  const auto eng = ConsoleEngine();
  LeasesPageInput in;
  in.report.leases = ::f::lease::LeaseAvailability::kUnreadable;
  in.report.lease_path = "/var/lib/f/dnsmasq.leases";
  in.report.detail = "Permission denied";
  auto data = LeasesPageView(in);
  data["role"] = "operator";
  const auto unreadable = RenderWith(eng, "fw/leases_rows", data);
  EXPECT_TRUE(Has(unreadable, "The lease file cannot be read"));
  EXPECT_TRUE(Has(unreadable, "Permission denied"));
  EXPECT_TRUE(Has(unreadable, "data-state=\"warn\""));
  LeasesPageInput empty;
  auto none_data = LeasesPageView(empty);
  none_data["role"] = "operator";
  const auto none = RenderWith(eng, "fw/leases_rows", none_data);
  EXPECT_TRUE(Has(none, "No device holds a lease"));
}

TEST(LeasesPageHtml, ADeviceInTheDockAndTheBoxsEvents) {
  const auto eng = ConsoleEngine();
  LeaseHistory h("");
  h.Append({{9000, "new", "52:54:00:00:00:01", "10.9.0.50", "", ""},
            {9500, "conflict", "52:54:00:00:00:01", "10.9.0.50", "",
             "52:54:00:00:00:07"}},
           10000);
  LeasesPageInput in;
  in.now_s = 10000;
  ::f::lease::Device a;
  a.mac = "52:54:00:00:00:01";
  a.address = "10.9.0.50";
  a.zone = "lan";
  a.active = true;
  a.expiry = 12000;
  in.report.devices = {a};
  in.history = &h;
  const auto dock =
      RenderWith(eng, "fw/lease_inspect",
                 LeaseDeviceView(in, "52:54:00:00:00:01"));
  EXPECT_TRUE(Has(dock, "data-title=\"10.9.0.50\""));
  EXPECT_TRUE(Has(dock, "10.9.0.50 was held by 52:54:00:00:00:07"));
  EXPECT_TRUE(Has(dock, "took 10.9.0.50"));
  const auto events = RenderWith(
      eng, "fw/lease_events", {{"history", LeaseEventsView(h, 10, 10000)}});
  EXPECT_TRUE(Has(events, "<tr data-event=\"conflict\" data-key=\""));
  EXPECT_TRUE(Has(events, "data-state=\"bad\">conflict</span>"));
  // A log's order: the older event above, the newest at the bottom.
  EXPECT_LT(events.find("data-event=\"new\""),
            events.find("data-event=\"conflict\""));
  const auto tick = RenderWith(eng, "fw/leases_tick", {{"v", 7}});
  EXPECT_TRUE(Has(tick, "<i id=\"leases-tick\" data-v=\"7\" hidden></i>"));
}

// Typed fields (einheit-ui's widgets.js): each says what it takes, and
// its refusal is the server's own sentence, with {} for the value.
TEST(TypedFields, TheServicesSheetsSayWhatTheirFieldsTake) {
  const auto eng = ConsoleEngine();
  const auto dns = RenderWith(
      eng, "fw/dns",
      SystemPage(DnsPageView(ServicesCandidate(), kServicesLive), true));
  for (const char* want :
       {"name=\"upstreams\" data-w=\"ip\" data-w-list=\"space\" "
        "data-w-msg=\"'{}' is not an address: an upstream resolver",
        "name=\"name\" data-w=\"hostname\" data-w-msg=\"'{}' is not a "
        "name: labels of letters",
        "name=\"address\" data-w=\"ip\" data-w-msg=\"'{}' is not an IPv4 "
        "or IPv6 address: a host record"}) {
    EXPECT_TRUE(Has(dns, want)) << want;
  }
  f::sysconfig::TimeStatus clock;
  const auto ntp = RenderWith(
      eng, "fw/ntp",
      SystemPage(NtpPageView(kServicesLive, kServicesLive, clock), true));
  EXPECT_TRUE(Has(ntp, "name=\"upstreams\" data-w=\"host\" "
                       "data-w-list=\"space\" data-w-msg=\"'{}' is not a "
                       "time server: a host name or an address\""));
  const auto logging = RenderWith(
      eng, "fw/logging",
      SystemPage(LoggingPageView(ServicesCandidate(), kServicesLive),
                 true));
  for (const char* want :
       {"name=\"host\" data-w=\"host\" data-w-msg=\"'{}' is not a "
        "collector: a host name or an address\"",
        "name=\"port\" data-w=\"port\" data-w-msg=\"port '{}' is not from "
        "1 to 65535\""}) {
    EXPECT_TRUE(Has(logging, want)) << want;
  }
  const auto routes = RenderWith(
      eng, "fw/routes",
      SystemPage(RoutesPageView(ServicesCandidate(), kServicesLive,
                                json::array(), true),
                 true));
  for (const char* want :
       {"name=\"to\" data-w=\"cidr\" data-w-msg=\"'{}' is not a "
        "destination: a prefix with its length",
        "name=\"via\" data-w=\"ip\" data-w-msg=\"'{}' is not a next hop",
        "name=\"metric\" data-w=\"int\" data-w-units=\"group\" "
        "data-w-max=\"999999\" "
        "data-w-msg=\"metric '{}' is not a number\""}) {
    EXPECT_TRUE(Has(routes, want)) << want;
  }
}

TEST(TypedFields, TheDhcpSheetsSayWhatTheirFieldsTake) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/dhcp", DhcpPage(true, true));
  for (const char* want :
       // No data-w-msg: einheit-ui's own sentences are this box's,
       // and there are three of them (not a pool, too small, host
       // bits), which one sentence would flatten.
       {"name=\"ranges\" data-w=\"ip4-range\" data-w-list=\"comma\" "
        "placeholder=\"10.9.0.100-10.9.0.200 or 10.9.0.0/24\"",
        "first-last or a prefix, comma-separated",
        "name=\"lease\" data-w=\"duration\" data-w-msg=\"'{}' is not a "
        "lease time: 600s, 30m, 12h or 2d\"",
        "name=\"gateway\" data-w=\"ipv4\"",
        "name=\"dns\" data-w=\"ipv4\" data-w-list=\"comma\"",
        "name=\"ntp\" data-w=\"ipv4\" data-w-list=\"comma\"",
        "name=\"domain\" data-w=\"hostname\" data-w-msg=\"'{}' is not a "
        "domain name\"",
        "name=\"search\" data-w=\"hostname\" data-w-list=\"space\"",
        "data-option-code data-w=\"int\" data-w-min=\"1\" "
        "data-w-max=\"254\"",
        "name=\"mac\" data-w=\"mac\" data-w-msg=\"'{}' is not a MAC "
        "address, like 52:54:00:f1:00:aa\"",
        "name=\"address\" data-w=\"ipv4\"",
        "name=\"hostname\" data-w=\"label\" data-w-msg=\"'{}' is not a "
        "hostname: letters, digits, - and _\""}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
}

TEST(TypedFields, AForwardsPortIsOnePortAndItsSourceAnIpv4Prefix) {
  const auto eng = ConsoleEngine();
  const auto html = RenderWith(eng, "fw/forwards", ForwardsPage(true));
  for (const char* want :
       {"name=\"port\" data-w=\"port\" data-w-msg=\"port: '{}' is not one "
        "port number, 1 to 65535.",
        "names a single target port",
        "name=\"target_port\" data-w=\"port\" data-w-msg=\"target port: "
        "'{}' is not one port number",
        "name=\"from\" data-w=\"ip4-or-cidr4\" data-w-msg=\"'{}' is not an "
        "IPv4 address or prefix (203.0.113.0/24)\""}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  // The target may carry its port (10.10.0.20:8080), which no type of
  // the kit takes: the server alone judges it.
  EXPECT_TRUE(Has(html, "name=\"target\" spellcheck=\"false\""));
}

TEST(TypedFields, ACertificateAndItsKeyArePemText) {
  const auto eng = ConsoleEngine();
  AccessInput in;
  in.user = "karl";
  in.role = "admin";
  auto data = AccessView(in);
  data["host"] = "fw-edge-01";
  data["ssh"] = json{{"shown", false}};
  data["cert"] = {{"shown", true},         {"may_set", true},
                  {"self_signed", true},   {"fingerprint", "AB:CD"},
                  {"until", "2027-12-08"}};
  const auto html = RenderWith(eng, "fw/access", data);
  for (const char* want :
       {"<span>Certificate<small class=\"c-fld-q\">PEM, with its chain"
        "</small></span>",
        "<textarea id=\"cert-pem\" rows=\"6\" data-w=\"pem\"",
        "<span>Private key<small class=\"c-fld-q\">PEM, no passphrase"
        "</small></span>",
        "<textarea id=\"cert-key\" rows=\"6\" data-w=\"pem\"",
        "id=\"cert-install\"", "</svg>Install</button>"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
}

TEST(TypedFields, AFlowTimeoutIsSecondsUpToThirtyDays) {
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{.hostname = "fw-edge-01"});
  KindsConsole(&c, 1000, 2);
  auto data = c.Connections(fixture::Ok(KindsFlows()), {}, 0);
  data["may_admin"] = true;
  data["may_run"] = true;
  const auto page = RenderWith(eng, "fw/connections", data);
  // 86,400 or 86.400 is taken; a letter is not: seconds are not 30k.
  EXPECT_TRUE(Has(page, "data-w=\"int\" data-w-units=\"group\" "
                        "data-w-min=\"1\" data-w-max=\"2592000\""));
  EXPECT_TRUE(Has(page, "'{}' is not a whole number of seconds from 1 to "
                        "2592000 (thirty days)"));
}

}  // namespace
}  // namespace einheit::adapters::fw
