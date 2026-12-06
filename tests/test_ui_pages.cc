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

#include <set>
#include <string>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/console.h"
#include "adapters/fw/views.h"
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
                const std::string& name, const json& ctx) -> std::string {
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
        "data-nav=\"System\"", "fw-edge-01", "fd connected",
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
        "3.0k/s", "<polyline points=", "data-plot-url=\"/api/plot?which="
        "throughput\"", "Drops by rule", "guests \u00b7 default drop :15",
        "Top dropped sources", "href=\"/traffic/drops?src=10.9.1.2\"",
        ">eth0<", ">native<", ">tcx<", "Recent reloads", ">reloaded<",
        "f6bab8f", "data-seg=\"range\"",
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
  EXPECT_TRUE(Has(b, "endpoints &lt;zone&gt; { drop_events = on }"));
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
  const auto bare = RenderWith(eng, "fw/drop_inspect", data);
  ASSERT_TRUE(Has(bare, "<!--FWL_CODE-->"));
  const auto html = SpliceRaw(bare, "<!--FWL_CODE-->", code);
  for (const char* want :
       {"data-tab=\"explain\"", "data-tab=\"raw\"", ">DROP<",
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

  const auto gone = RenderWith(eng, "fw/drop_inspect", c.DropInspect(99));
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
  const auto page = RenderWith(
      eng, "fw/connections",
      c.Connections(fixture::Ok(ct), {}, 6'000'000'000ULL));
  for (const char* want :
       {"data-poll=\"/traffic/connections/rows\"", "data-keys",
        "172.17.0.3:47670", "146.75.122.132:80", ">established<",
        "1 shown of 1 matching, 1 tracked",
        // The raw reply rides on the row, escaped into the attribute.
        "data-raw=\"{&quot;delivered&quot;:true"}) {
    EXPECT_TRUE(Has(page, want)) << want;
  }
  const auto down = RenderWith(
      eng, "fw/connections_rows",
      c.Connections(fixture::Down("fd is not answering"), {}, 0));
  EXPECT_TRUE(Has(down, "data-empty=\"down\""));
  EXPECT_FALSE(Has(down, "<table"));

  const auto nat = RenderWith(
      eng, "fw/nat",
      c.Nat(fixture::Ok(json{{"translations", json::array()}}), {}));
  EXPECT_TRUE(Has(nat, "This policy translates nothing"));
  EXPECT_TRUE(Has(nat, "data-poll=\"/traffic/nat/rows\""));
}

TEST(SystemPage, Renders) {
  const auto eng = ConsoleEngine();
  Console c(ConsoleConfig{.hostname = "fw-edge-01"});
  Sample(&c);
  const auto html = RenderWith(eng, "fw/system", c.System("karl", "admin"));
  EXPECT_TRUE(Has(html, "0.15.1 (c43eb3f6989d, Release)"));
  EXPECT_TRUE(Has(html, "lost when the dashboard restarts"));
  EXPECT_TRUE(Has(html, "<dd>karl</dd>"));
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
        "einheit f on <b>fw-edge-01</b>", "f 0.15.1", "id=\"reveal\"",
        "Caps Lock is on", "autocomplete=\"current-password\"",
        "prefers-color-scheme"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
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

}  // namespace
}  // namespace einheit::adapters::fw
