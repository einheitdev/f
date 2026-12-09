// The Changes area's page, rendered from the real templates: Pending
// with its groups, strip and apply sheet, Live, and History, for an
// operator and a viewer.

#include <string>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/changes_view.h"
#include "adapters/fw/policy_check.h"
#include "adapters/fw/prefs.h"
#include "adapters/fw/views.h"
#include "einheit/ui/render/template_engine.h"
#include "f/sysconfig/change_rules.h"
#include "f/sysconfig/features.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace sc = ::f::sysconfig;

constexpr const char* kLive = R"(interfaces:
  lan0:
    address: 10.9.0.1/24
    zone: lan
services:
  dns:
    - zone: lan
      upstream: [9.9.9.9]
)";

constexpr const char* kCand = R"(interfaces:
  lan0:
    address: 10.9.0.1/24
    zone: lan
services:
  dns:
    - zone: lan
      upstream: [9.9.9.9, 1.1.1.1]
logging:
  remote:
    - host: 192.0.2.5
      protocol: udp
)";

auto Engine() -> ui::render::TemplateEngine {
  ui::render::TemplateEngineConfig cfg;
  cfg.search_paths = {FW_TEMPLATES_DIR, FW_FRAMEWORK_TEMPLATES_DIR};
  return ui::render::TemplateEngine(std::move(cfg));
}

auto Render(json data) -> std::string {
  data["allow"] = ConsoleAllowJson(::f::sysconfig::FeatureSet());
  auto eng = Engine();
  auto r = eng.Render("fw/changes_area", data);
  EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message);
  return r.value_or("");
}

auto Has(const std::string& html, const std::string& what) -> bool {
  return html.find(what) != std::string::npos;
}

// The page as the route assembles it for a mixed candidate: a policy
// file whose test fails, DNS, and a log collector the validator warns
// about.
auto PendingPage(const std::string& role, const sc::ChangeRules& rules)
    -> json {
  ChangesInput in;
  in.policy_source = "/etc/f/rules.fw";
  const std::string a =
      "@xdp(wan)\nallow if pkt.proto == tcp and pkt.dst_port == 22\n"
      "default drop\n";
  const std::string b =
      "@xdp(wan)\nallow if pkt.proto == tcp and pkt.dst_port == 22 and "
      "pkt.src_ip in admins\n<script>x\ndefault drop\n";
  auto d = DiffSummary(a, b);
  in.policy_files = json::array(
      {{{"name", "rules.fw"}, {"state", "changed"}, {"diff", d}}});
  in.system_live = kLive;
  in.system_candidate = kCand;
  auto groups = ChangeGroups(in);
  CheckInput chk;
  chk.single_file = "rules.fw";
  chk.check = {{"ok", true}, {"diagnostics", json::array()}};
  chk.test = {
      {"state", "fail"},
      {"passed", 1},
      {"total", 2},
      {"cases",
       json::array({{{"file", "ssh.pkt"},
                     {"pass", false},
                     {"detail", "interpreter: expected allow, got drop "
                                "(the default, line 4)"}},
                    {{"file", "telnet.pkt"}, {"pass", true}}})}};
  chk.system = {{"ok", true},
                {"errors", 0},
                {"warnings", 1},
                {"diagnostics",
                 json::array({{{"code", "SC072"},
                               {"severity", "warning"},
                               {"message", "UDP drops lines"},
                               {"hint", ""},
                               {"line", 12}}})}};
  auto unplaced = Annotate(&groups, chk);
  json progress = {{"viewed", 1}, {"total", groups.size()}, {"pct", 33},
                   {"all", false}};
  for (auto& g : groups) g["viewed"] = g.value("id", "") == "sys-dns";
  auto strip = CheckStrip(chk, true, true, json::array(),
                          {{"state", "good"}, {"value", "#41"}});
  DecorateStrip(&strip);
  DecorateGroups(&groups);
  const bool failing = true;
  json data = {
      {"scene", "pending"},
      {"role", role},
      {"user", "karl"},
      {"may_change", MayChange(role)},
      {"is_admin", role == "admin"},
      {"has_live", false},
      {"live_mine", false},
      {"live", json::object()},
      {"groups", groups},
      {"sections", ChangeSections(groups)},
      {"pick", PickGroup(groups, "")},
      {"picked", false},
      {"progress", progress},
      {"strip", strip},
      {"unplaced", unplaced},
      {"base", {{"value", "#41"}, {"rebase", false}}},
      {"counts", {{"groups", groups.size()}, {"added", 4}, {"removed", 2}}},
      {"pending_n", groups.size()},
      {"history_n", 3},
      {"health", {{"good", 0}, {"warn", 0}, {"bad", 0}}},
      {"entry", json::object()},
      {"meta", json::array()},
      {"items", json::array()},
      {"item", nullptr},
      {"pick_key", ""},
      {"git", false},
      {"may_restore", false},
      {"apply",
       {{"can", true},
        {"why_not", ""},
        {"waits", false},
        {"waits_for", 0},
        {"failing", failing},
        {"failing_tests", json::array({{{"file", "ssh.pkt"}}})},
        {"windows", WindowOptions(rules)},
        {"min", rules.confirm_min},
        {"max", rules.confirm_max},
        {"rules",
         {{"review", rules.review},
          {"comment", rules.comment},
          {"tests", sc::TestRuleName(rules.tests)},
          {"confirm", "2 to 30 min · 5"}}},
        {"needs",
         {{"review", rules.review},
          {"comment", rules.comment},
          {"reason", rules.tests == sc::TestRule::kOverrideReason},
          {"override", rules.tests != sc::TestRule::kMustPass}}}}}};
  return data;
}

auto Strict() -> sc::ChangeRules {
  sc::ChangeRules r;
  r.review = true;
  r.comment = true;
  r.tests = sc::TestRule::kOverrideReason;
  r.confirm_min = 2;
  r.confirm_max = 30;
  return r;
}

}  // namespace

TEST(ChangesPage, PendingListsTheGroupsAndShowsTheFirstWithAProblem) {
  const auto html = Render(PendingPage("operator", Strict()));
  for (const char* want :
       {"id=\"chg-tab-pending\" aria-current=\"page\"",
        "data-pick=\"fw-rules\"", "data-pick=\"sys-dns\"",
        "data-pick=\"sys-logging\"",
        // The policy group, which has a failing test, is shown first.
        "data-detail=\"fw-rules\" data-mode=\"split\"",
        // YAML opens in words.
        "data-detail=\"sys-dns\" data-mode=\"sem\"",
        "lan: upstream", "<s>9.9.9.9</s>", "<b>9.9.9.9, 1.1.1.1</b>",
        // The checks as one strip.
        "data-check=\"compile\"", "data-check=\"tests\"",
        "data-check=\"system\"", "data-check=\"base\"", "#41",
        // The failing test is under a line, and so is the warning.
        "ssh.pkt: interpreter: expected allow, got drop",
        "SC072: UDP drops lines",
        // Viewed: one of three, ticked where it is.
        "data-chg-viewed=\"sys-dns\"", ">1/3<"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  // What a candidate holds is text, never markup.
  EXPECT_FALSE(Has(html, "<script>x"));
  EXPECT_TRUE(Has(html, "&lt;script&gt;x"));
  // Every group but the one picked is hidden until picked.
  EXPECT_TRUE(Has(html, "data-detail=\"sys-dns\" data-mode=\"sem\" "
                        "data-lang=\"yaml\" aria-label=\"DNS\" hidden"));
}

TEST(ChangesPage, TheApplySheetAsksWhatTheChangeRulesWant) {
  auto rules = Strict();
  rules.confirm_default = 10;
  const auto html = Render(PendingPage("operator", rules));
  for (const char* want :
       {"id=\"chg-apply-sheet\"",
        "id=\"chg-apply\" data-post=\"/changes/apply\"",
        "<option value=\"2\">2 minutes</option>",
        "<option value=\"10\" selected>10 minutes</option>",
        "<option value=\"30\">30 minutes</option>",
        "id=\"chg-rule-review\"", "data-chg-viewed-state",
        "name=\"override_tests\" value=\"yes\"", "name=\"reason\"",
        "tests: override-reason", "name=\"comment\"",
        "required aria-required=\"true\""}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  EXPECT_FALSE(Has(html, "<option value=\"1\">"));
  EXPECT_FALSE(Has(html, "<option value=\"60\">"));
  // With no rule set: no tick to show, an optional comment, no reason.
  sc::ChangeRules none;
  auto plain_data = PendingPage("operator", none);
  plain_data["apply"]["needs"]["reason"] = false;
  const auto plain = Render(plain_data);
  EXPECT_FALSE(Has(plain, "id=\"chg-rule-review\""));
  EXPECT_FALSE(Has(plain, "name=\"reason\""));
  EXPECT_FALSE(Has(plain, "aria-required"));
  EXPECT_TRUE(Has(plain, "<small class=\"c-fld-q\">optional</small>"));
}

TEST(ChangesPage, ARefusedApplySaysWhyAndHasNoButton) {
  auto data = PendingPage("operator", Strict());
  data["apply"]["can"] = false;
  data["apply"]["why_not"] = "the candidate does not compile";
  const auto html = Render(data);
  EXPECT_TRUE(Has(html, "id=\"chg-apply\" data-post=\"/changes/apply\" "
                        "disabled>"));
  EXPECT_TRUE(Has(html, "Not applicable: the candidate does not compile."));
}

TEST(ChangesPage, SomebodyElsesChangeMakesYoursWait) {
  auto data = PendingPage("operator", Strict());
  data["has_live"] = true;
  data["live"] = {{"n", 43},
                  {"user", "dana"},
                  {"via", "CLI"},
                  {"comment", "8443 for the portal"},
                  {"touched", json::array({"Policy"})},
                  {"overlap", json::array({"rules.fw"})},
                  {"extend", true}};
  data["live_left"] = "2:58";
  data["live_avatar"] = "da";
  data["apply"]["waits"] = true;
  data["apply"]["waits_for"] = 43;
  const auto html = Render(data);
  for (const char* want :
       {"Waits for #43", "dana's #43 is live", "rules.fw too",
        "id=\"chg-look\"", "id=\"chg-tab-live\""}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  EXPECT_FALSE(Has(html, "id=\"chg-apply-open\""));
  // The bar keeps its own buttons on Pending: the strip only looks.
  EXPECT_FALSE(Has(html, "data-bar-quiet"));
}

TEST(ChangesPage, ALiveChangeIsWatchedAndEndedFromThePage) {
  auto data = PendingPage("operator", Strict());
  data["scene"] = "live";
  data["has_live"] = true;
  data["live_mine"] = true;
  data["live"] = {{"n", 42},
                  {"user", "karl"},
                  {"via", "console"},
                  {"comment", "Admins only on SSH"},
                  {"touched", json::array({"Policy", "Services"})},
                  {"extend", false}};
  data["live_left"] = "3:41";
  data["live_when"] = "14:02";
  for (auto& g : data["groups"]) {
    g["health"] = {{"state", "good"}, {"text", "armed 3 of 3"},
                   {"icon", "check"}};
  }
  data["sections"] = ChangeSections(data["groups"]);
  data["health"] = {{"good", 3}, {"warn", 0}, {"bad", 0}};
  const auto html = Render(data);
  for (const char* want :
       {"data-bar-quiet=\"true\"", "#42 is live", "id=\"chg-confirm\" "
        "data-post=\"/changes/confirm\"", "id=\"chg-revert\"",
        "Revert #42 now?", "Since apply", "armed 3 of 3",
        "id=\"chg-no-extend\""}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  EXPECT_FALSE(Has(html, "data-chg-viewed="));
  EXPECT_FALSE(Has(html, "id=\"chg-apply-sheet\""));
}

TEST(ChangesPage, AViewerSeesEverythingAndNoControl) {
  const auto html = Render(PendingPage("viewer", Strict()));
  EXPECT_TRUE(Has(html, "data-pick=\"fw-rules\""));
  for (const char* gone :
       {"data-chg-viewed=", "id=\"chg-apply-open\"", "id=\"chg-apply-sheet\"",
        "data-post=\"/changes/discard\"", "id=\"chg-discard-all\""}) {
    EXPECT_FALSE(Has(html, gone)) << gone;
  }
}

TEST(ChangesPage, HistoryShowsAChangeAndOffersItsVersionToAnAdmin) {
  auto data = PendingPage("admin", Strict());
  data["scene"] = "history";
  data["git"] = true;
  data["items"] = json::array(
      {{{"key", "41"}, {"n", 41}, {"sha", "8e41d07aa"}, {"short", "8e41d07"},
        {"who", "dana"}, {"avatar", "da"}, {"via", "console"},
        {"when_s", 1796760000}, {"comment", "DNS for the LAN"},
        {"tags", json::array({"Services"})}, {"outcome", "confirmed"}},
       {{"key", "40"}, {"n", 40}, {"sha", ""}, {"short", ""}, {"who", "e2e"},
        {"avatar", "e2"}, {"via", "CLI"}, {"when_s", 1796750000},
        {"comment", "lan0: an address"}, {"tags", json::array({"Network"})},
        {"outcome", "expired"}}});
  data["item"] = data["items"][0];
  data["pick_key"] = "41";
  data["may_restore"] = true;
  data["entry"] = {{"from", "10.9.0.23"}, {"window_s", 300},
                   {"window_min", 5}, {"ended_by", "dana"}};
  const auto html = Render(data);
  for (const char* want :
       {"id=\"chg-tab-history\" aria-current=\"page\"",
        "href=\"/changes/history/41\" data-pick=\"41\"",
        "data-o=\"confirmed\"", "data-o=\"expired\"",
        "id=\"chg-restore\" data-post=\"/settings/history/8e41d07aa/restore\"",
        "Restore #41 into Pending?", "id=\"chg-log\"", "id=\"chg-remote\"",
        "window 5 min", "by dana", "lan: upstream"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  data["may_restore"] = false;
  EXPECT_FALSE(Has(Render(data), "id=\"chg-restore\""));
}

}  // namespace einheit::adapters::fw
