/// @file test_ui_l7.cc
/// @brief Filtering by name in the console (LAYER7_REDESIGN.md § 7): the
/// Names page's view model and its rendered template, a rule's row by
/// name, and the drop inspector's words for a drop f-l7 decided.
///
/// Off, idle, up, waiting and stale are five facts with five remedies;
/// each test feeds two of them a careless page would draw alike and
/// requires the pages to differ.

#include <gtest/gtest.h>

#include <string>
#include <utility>

#include <nlohmann/json.hpp>

#include "adapters/fw/names_page.h"
#include "adapters/fw/policy_builder.h"
#include "adapters/fw/views.h"
#include "einheit/ui/render/template_engine.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

auto Has(const std::string& hay, const std::string& needle) -> bool {
  return hay.find(needle) != std::string::npos;
}

auto Ok(json body) -> FdAnswer {
  FdAnswer a;
  a.ok = true;
  a.body = std::move(body);
  return a;
}

auto Status(const std::string& state) -> json {
  const bool holds = state == "up" || state == "stale" || state == "waiting";
  json j = {{"enabled", state != "off"},
            {"connected", state == "up" || state == "idle"},
            {"holds", holds},
            {"state", state},
            {"heartbeat_age_ms",
             state == "waiting" ? json(nullptr)
             : state == "stale" ? json(2500)
                                : json(60)},
            {"zones", json::array()},
            {"decisions_per_s", 8.25},
            {"f_l7", {{"pid", 77}, {"workers", 2}}},
            {"decided", {{"allowed", 1234}, {"denied", 9}}},
            {"pending",
             {{"now", 2}, {"per_source_cap", 64}, {"global_cap", 8192}}},
            {"guarded", 1},
            {"releases", 0},
            {"late_reinjections", 0},
            {"resends", {{"guard", 3}, {"released", 0}}},
            {"resets",
             {{"rule", 9}, {"per_source_cap", 0}, {"global_cap", 0},
              {"no_rules", 0}}},
            {"drops", {{"fragment", 0}, {"orphan", 4}}},
            {"fail_mode_resets", {{"both_ends", 2}, {"client_only", 0}}},
            {"bypassed", 0}};
  if (holds) {
    j["zones"] = json::array({{{"zone", "lan"},
                               {"fail", "closed"},
                               {"names", "drops"},
                               {"held", {"tcp/443", "tcp/80"}}}});
  }
  return j;
}

auto Flows() -> json {
  return {{"total", 2},
          {"shown", 2},
          {"matched", 2},
          {"by_state", {{"denied", 1}, {"allowed", 1}}},
          {"flows",
           {{{"state", "denied"},
             {"src", "203.0.113.1"},
             {"sport", 61000},
             {"dst", "198.51.100.9"},
             {"dport", 443},
             {"name", "www.tiktok.com"},
             {"rule", 0},
             {"rule_at", "rules.fw:56"},
             {"rule_text", "drop if pkt.dst_port == 443 and tls.sni in b"},
             {"idle_s", 2},
             {"client", {{"src", "10.9.0.2"}, {"sport", 40000}}}},
            {{"state", "allowed"},
             {"src", "203.0.113.1"},
             {"sport", 61001},
             {"dst", "198.51.100.10"},
             {"dport", 443},
             {"name", nullptr},
             {"rule", 2},
             {"idle_s", 0}}}}};
}

auto Render(const json& ctx) -> std::string {
  ui::render::TemplateEngineConfig cfg;
  cfg.search_paths = {FW_TEMPLATES_DIR};
  ui::render::TemplateEngine eng(std::move(cfg));
  auto r = eng.Render("fw/names", ctx);
  EXPECT_TRUE(r.has_value()) << (r ? std::string() : r.error().message);
  return r.value_or(std::string());
}

TEST(NamesView, OffOffersToTurnItOnAndListsNothing) {
  auto v = NamesView(Ok(Status("off")), FdAnswer{}, true, "");
  EXPECT_EQ(v["word"], "off");
  EXPECT_TRUE(v["can_toggle"].get<bool>());
  EXPECT_TRUE(v["facts"].empty());
  const auto page = Render(v);
  EXPECT_TRUE(Has(page, "Filtering by name is off")) << page;
  EXPECT_TRUE(Has(page, ">Turn on<")) << page;
  EXPECT_FALSE(Has(page, "names-flows")) << page;
  // A viewer is told, and offered nothing.
  auto viewer = NamesView(Ok(Status("off")), FdAnswer{}, false, "");
  EXPECT_FALSE(viewer["can_toggle"].get<bool>());
  EXPECT_FALSE(Has(Render(viewer), "names-toggle"));
}

TEST(NamesView, UpSaysWhatIsHeldAndTheConnections) {
  auto v = NamesView(Ok(Status("up")), Ok(Flows()), true, "");
  EXPECT_EQ(v["word"], "up");
  EXPECT_EQ(v["tone"], "good");
  // Holding: it cannot be turned off from here, and the page says why.
  EXPECT_FALSE(v["can_toggle"].get<bool>());
  EXPECT_TRUE(Has(v["toggle_note"].get<std::string>(), "take those rules"));
  const auto page = Render(v);
  EXPECT_TRUE(Has(page, "f-l7 is deciding")) << page;
  EXPECT_TRUE(Has(page, "tcp/443, tcp/80")) << page;
  EXPECT_TRUE(Has(page, "reset while f-l7 is gone")) << page;
  EXPECT_TRUE(Has(page, "1 234")) << page;
  EXPECT_TRUE(Has(page, "8.2/s")) << page;
  EXPECT_TRUE(Has(page, "2 now, at most 64 a client and 8 192 in all"))
      << page;
  EXPECT_TRUE(Has(page, "9 by a rule")) << page;
  EXPECT_TRUE(Has(page, "4 orphan")) << page;
  EXPECT_TRUE(Has(page, "2 while f-l7 was gone")) << page;
  EXPECT_TRUE(Has(page, "www.tiktok.com")) << page;
  EXPECT_TRUE(Has(page, "10.9.0.2:40000")) << page;
  // The rule by where it is in the policy, as the drop inspector names
  // it, never by f-l7's place in its ruleset.
  EXPECT_TRUE(Has(page, ">rules.fw:56</td>")) << page;
  EXPECT_TRUE(Has(page, "title=\"drop if pkt.dst_port == 443 and tls.sni in "
                        "b\">rules.fw:56")) << page;
  EXPECT_FALSE(Has(page, "<td>0</td>")) << page;
  EXPECT_TRUE(Has(page, "2 shown of 2 held or decided: 1 allowed, 1 denied"))
      << page;
  EXPECT_FALSE(Has(page, "names-toggle")) << page;
}

TEST(NamesView, StaleAndWaitingAreNotUp) {
  const auto stale = Render(NamesView(Ok(Status("stale")), Ok(Flows()),
                                      true, ""));
  EXPECT_TRUE(Has(stale, "f-l7 is not deciding")) << stale;
  EXPECT_TRUE(Has(stale, "2.5 s old")) << stale;
  EXPECT_FALSE(Has(stale, "f-l7 is deciding")) << stale;
  const auto waiting = Render(NamesView(Ok(Status("waiting")), Ok(Flows()),
                                        true, ""));
  EXPECT_TRUE(Has(waiting, "never written its heartbeat")) << waiting;
  EXPECT_TRUE(Has(waiting, "never written")) << waiting;
}

TEST(NamesView, IdleIsOnAndSaysHowToAddARule) {
  json empty = {{"flows", json::array()}, {"total", 0}, {"shown", 0}};
  auto v = NamesView(Ok(Status("idle")), Ok(empty), true, "");
  EXPECT_EQ(v["word"], "on");
  EXPECT_TRUE(v["can_toggle"].get<bool>());
  const auto page = Render(v);
  EXPECT_TRUE(Has(page, "no rule decides by name")) << page;
  EXPECT_TRUE(Has(page, ">Turn off<")) << page;
  EXPECT_TRUE(Has(page, "No connection held or decided")) << page;
  auto filtered = NamesView(Ok(Status("idle")), Ok(empty), true, "*.x");
  EXPECT_TRUE(Has(Render(filtered), "No name matches *.x"));
}

TEST(NamesView, FdDownIsNotOff) {
  FdAnswer down;
  down.error = "fd is not running";
  auto v = NamesView(down, FdAnswer{}, true, "");
  EXPECT_EQ(v["word"], "unknown");
  EXPECT_FALSE(v["can_toggle"].get<bool>());
  const auto page = Render(v);
  EXPECT_TRUE(Has(page, "fd is not answering")) << page;
  EXPECT_FALSE(Has(page, "Filtering by name is off")) << page;
}

TEST(NamesView, CountsFdHasNotYetMadeAreNotAFault) {
  // As fd answers between a policy load and f-l7's first report: the
  // counts it has not made are null (seen on a dev box, where the page
  // answered 500).
  auto st = Status("up");
  for (const char* k : {"bypassed", "drops", "held", "fail_mode_resets",
                        "fast_open_stripped", "to_the_box",
                        "heartbeat_age_ms"}) {
    st[k] = nullptr;
  }
  json v;
  EXPECT_NO_THROW(v = NamesView(Ok(st), Ok(Flows()), true, ""));
  EXPECT_NO_THROW(Render(v));
}

TEST(NamesAsk, TheFormIsTheWordsShowVerdictTakes) {
  EXPECT_EQ(NamesAskWords({{"from", "192.168.1.20"},
                           {"to", "203.0.113.9:443"},
                           {"proto", "tcp"},
                           {"kind", "sni"},
                           {"name", "www.tiktok.com"},
                           {"zone", ""}}),
            (std::vector<std::string>{"tcp", "from", "192.168.1.20", "to",
                                      "203.0.113.9:443", "sni",
                                      "www.tiktok.com"}));
  EXPECT_EQ(NamesAskWords({{"from", "a"},
                           {"to", "b"},
                           {"proto", "udp"},
                           {"kind", "host"},
                           {"name", "x.example"},
                           {"zone", "lan"}}),
            (std::vector<std::string>{"lan", "udp", "from", "a", "to", "b",
                                      "host", "x.example"}));
  // No name, or none chosen: the rules the name decides between.
  EXPECT_EQ(NamesAskWords({{"from", "a"}, {"to", "b"}, {"kind", "none"},
                           {"name", "x"}}),
            (std::vector<std::string>{"tcp", "from", "a", "to", "b"}));
}

TEST(NamesAsk, TheAnswerSaysWhoDecidesAndHow) {
  // `proxy to`: terminated and handed to the proxy, as `show verdict`
  // says it.
  json v = {{"action", "proxy"},
            {"decided_by", "rule"},
            {"line", 8},
            {"statement", "proxy to squid if pkt.dst_port == 80"},
            {"file", "/etc/f/rules.fw"},
            {"zone", "lan"},
            {"zone_found_by", "this box reaches 192.168.1.20 by lan0"},
            {"packet", "tcp 192.168.1.20 -> 203.0.113.9:80"},
            {"tables", "live"},
            {"dns_answers", 2},
            {"l7",
             {{"held", true},
              {"terminated", true},
              {"decision",
               {{"verdict", "proxy"},
                {"upstream", "squid"},
                {"line", 8},
                {"statement", "proxy to squid if pkt.dst_port == 80"}}}}}};
  const auto a = NamesAnswer(v);
  EXPECT_EQ(a["action"], "proxy");
  EXPECT_EQ(a["tone"], "info");
  EXPECT_EQ(a["where"], "line 8 of /etc/f/rules.fw");
  EXPECT_EQ(a["found_by"], "this box reaches 192.168.1.20 by lan0");
  ASSERT_EQ(a["l7"].size(), 1u);
  EXPECT_TRUE(Has(a["l7"][0]["text"], "hands it to the proxy squid"));
  EXPECT_TRUE(Has(a["notes"].dump(), "the 2 DNS answers"));
  // Held, no name given: the rules it decides between, as a list.
  v["action"] = "drop";
  v["l7"] = {{"held", true},
             {"decision", nullptr},
             {"depends", {{{"line", 7}, {"statement", "drop if x"}}}},
             {"otherwise", {{"line", 9}, {"statement", "redirect to wan"}}},
             {"ech_public", true}};
  const auto b = NamesAnswer(v);
  EXPECT_EQ(b["tone"], "bad");
  EXPECT_EQ(b["l7"][1], json({{"text", "line 7: drop if x"}, {"item", true}}));
  EXPECT_TRUE(Has(b["l7"].back()["text"], "Encrypted Client Hello"));
  // Rendered: the form keeps what was asked, and the answer is there.
  auto page = NamesView(Ok(Status("up")), Ok(Flows()), true, "");
  page["ask"] = {{"asked", true}, {"from", "192.168.1.20"},
                 {"to", "203.0.113.9:80"}, {"proto", "tcp"},
                 {"kind", "host"}, {"name", "www.example.com"},
                 {"zone", ""}, {"answer", a}};
  auto html = Render(page);
  for (const char* want :
       {"id=\"names-ask-form\" method=\"get\" "
        "action=\"/policy/names#names-ask\"",
        "name=\"ask_name\" value=\"www.example.com\"",
        "<option value=\"host\" selected>HTTP host</option>",
        "id=\"names-ask-answer\" data-state=\"info\"",
        "arriving in zone lan (this box reaches 192.168.1.20 by lan0)",
        "hands it to the proxy squid", "line 8 of /etc/f/rules.fw"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  page["ask"] = {{"asked", true}, {"from", "x"}, {"to", ""}, {"proto", "tcp"},
                 {"kind", "sni"}, {"name", ""}, {"zone", ""},
                 {"error", "'x' is not an address"}};
  html = Render(page);
  EXPECT_TRUE(Has(html, "id=\"names-ask-error\" role=\"alert\">"));
  EXPECT_TRUE(Has(html, "is not an address</div>"));
  page["ask"] = {{"asked", false}, {"from", ""}, {"to", ""}, {"proto", ""},
                 {"kind", ""}, {"name", ""}, {"zone", ""}};
  html = Render(page);
  EXPECT_TRUE(Has(html, "id=\"names-ask-form\""));
  EXPECT_FALSE(Has(html, "names-ask-answer"));
}

TEST(NamesNav, AWordForEachState) {
  EXPECT_EQ(NamesNavWord(Status("off")), "off");
  EXPECT_EQ(NamesNavWord(Status("idle")), "on");
  EXPECT_EQ(NamesNavWord(Status("up")), "up");
  EXPECT_EQ(NamesNavWord(Status("stale")), "down");
  EXPECT_EQ(NamesNavWord(Status("waiting")), "down");
  EXPECT_EQ(NamesNavWord(json(nullptr)), "");
}

TEST(L7Drop, TheInspectorSaysByNameAndTheEchCaveat) {
  auto w = L7DropWords("lan", "drop if pkt.dst_port == 443 and tls.sni in b",
                       12, "rules.fw", "www.tiktok.com", false);
  EXPECT_EQ(w["headline"], "Dropped by name");
  EXPECT_TRUE(Has(w["prose"], "on the first bytes its client sent"));
  EXPECT_TRUE(Has(w["prose"], "line 12 of rules.fw"));
  EXPECT_FALSE(Has(w["prose"], "Encrypted Client Hello"));
  EXPECT_EQ(w["name_fact"], "www.tiktok.com");
  auto ech = L7DropWords("lan", "drop if tls.sni == \"x\"", 3, "rules.fw",
                         "cloudflare-ech.com", false);
  EXPECT_TRUE(Has(ech["prose"], "Encrypted Client Hello"));
  auto refused = L7DropWords("lan", "refused", 0, "rules.fw", "", true);
  EXPECT_EQ(refused["headline"], "Refused by f-l7");
  EXPECT_TRUE(Has(refused["name_fact"], "none"));
  auto deflt = L7DropWords("lan", "default drop", 20, "rules.fw", "a.b",
                           false);
  EXPECT_EQ(deflt["headline"], "No rule allowed the name");
}

TEST(L7Row, ARuleByNameSaysItsNameWhereItGoes) {
  const auto rule = ParseRule(
      "drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni "
      "ends_with \".tiktok.com\"");
  ASSERT_TRUE(rule.has_value());
  json row = {{"editable", true}, {"rule", FormFields(*rule)}};
  const auto cells = RuleCells(row);
  EXPECT_EQ(cells["c_dst"], "TLS name ends with .tiktok.com");
  EXPECT_EQ(cells["c_port"], ":443");
  EXPECT_EQ(cells["c_proto"], "tcp");
  // With no protocol, TLS on TCP and QUIC on UDP.
  const auto both = ParseRule(
      "drop if pkt.dst_port == 443 and tls.sni ends_with \".tiktok.com\"");
  ASSERT_TRUE(both.has_value());
  json row2 = {{"editable", true}, {"rule", FormFields(*both)}};
  EXPECT_EQ(RuleCells(row2)["c_proto"], "tcp, udp");
  EXPECT_TRUE(Has(cells["summary"], "TLS name ends with .tiktok.com"));
  EXPECT_EQ(NameCondition({{"name_field", "http.host"},
                           {"name_op", "=="},
                           {"name", "shop.example"}}),
            "HTTP host is shop.example");
  EXPECT_EQ(NameCondition({{"name_field", "tls.sni"},
                           {"name_op", "in"},
                           {"name", "blocked"}}),
            "TLS name in table blocked");
  EXPECT_EQ(NameCondition({{"name_field", "none"}}), "");
}

TEST(L7Row, TheRulesTemplateDrawsTheBadgeAndTheHeldPorts) {
  // The builder's view, through RuleCells, as the page renders it.
  auto view = BuilderView(
      "zone lan = [lan0]\n@xdp(lan)\n"
      "drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni "
      "ends_with \".tiktok.com\"\n"
      "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
      "default drop\n");
  auto& z = view["zones"][0];
  z["selected"] = true;
  z["count"] = z["rows"].size();
  z["ports"] = "lan0";
  z["ports_all"] = "lan0";
  z["counts"] = false;
  z["dropped"] = "";
  z["dropping"] = false;
  z["moved"] = 0;
  z["move_note"] = "";
  z["move_state"] = "";
  z["observable"] = true;
  z["drop_events"] = false;
  z["stats"] = false;
  z["held_text"] = "tcp/443";
  for (auto& r : z["rows"]) {
    r["hits"] = "";
    r["hits_n"] = "";
    r.update(RuleCells(r));
    r["rule_json"] = r["rule"].dump();
  }
  json ctx = {{"zones", view["zones"]},
              {"zone", "lan"},
              {"zones_json", "[]"},
              {"other_blocks", json::array()},
              {"may_change", true},
              {"select", ""},
              {"prefill", "{}"},
              {"has_prefill", false},
              {"kinds_json", "{}"},
              {"tables", json::array()},
              {"read_only_why", ""},
              {"pending", false},
              {"candidate",
               {{"dirty", false}, {"stale", false}, {"exists", false},
                {"edit_count", 0}}},
              {"file", "rules.fw"},
              {"role", "admin"},
              {"l7_needed", true},
              {"l7_needed_text", "This policy has rules by name."},
              {"is_admin", true}};
  ui::render::TemplateEngineConfig cfg;
  cfg.search_paths = {FW_TEMPLATES_DIR};
  ui::render::TemplateEngine eng(std::move(cfg));
  auto r = eng.Render("fw/rules", ctx);
  ASSERT_TRUE(r.has_value()) << r.error().message;
  EXPECT_TRUE(Has(*r, "holds tcp/443 for f-l7")) << *r;
  EXPECT_TRUE(Has(*r, "class=\"c-l7-badge\"")) << *r;
  // One rule by name, one badge.
  EXPECT_EQ(r->find("c-l7-badge\""), r->rfind("c-l7-badge\""));
  EXPECT_TRUE(Has(*r, "Filtering by name is off.")) << *r;
  EXPECT_TRUE(Has(*r, "/policy/names/set")) << *r;
  EXPECT_TRUE(Has(*r, "name=\"name_field\"")) << *r;
  // `proxy to`: "hand to proxy" is there, off while the policy
  // declares no proxy to pick.
  EXPECT_TRUE(Has(*r, "<option value=\"proxy\" disabled>hand to proxy"))
      << *r;
  ctx["upstreams"] = json::array({"squid", "envoy"});
  auto with = eng.Render("fw/rules", ctx);
  ASSERT_TRUE(with.has_value()) << with.error().message;
  EXPECT_TRUE(Has(*with, "<option value=\"proxy\">hand to proxy")) << *with;
  EXPECT_TRUE(Has(*with, "<option value=\"squid\">squid</option><option "
                         "value=\"envoy\">envoy</option>"))
      << *with;
}

}  // namespace
}  // namespace einheit::adapters::fw
