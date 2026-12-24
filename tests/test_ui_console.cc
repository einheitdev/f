/// @file test_ui_console.cc
/// @brief The console's judgement: what the shell, the Overview and
/// the Traffic pages say for what fd answered.
///
/// The claims under test are the ones a dashboard gets wrong quietly:
/// a number nobody measured, an empty table that does not say which
/// kind of empty it is, a rule quoted from a file that is not what is
/// loaded, a rate invented across a counter that started again.

#include <cctype>
#include <set>
#include <algorithm>
#include <string>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/console.h"
#include "einheit/ui/numbers.h"
#include "support/ui_console_fixture.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
using fixture::DownTick;
using fixture::Drops;
using fixture::Event;
using fixture::FirstTick;
using fixture::Ok;
using fixture::Tick;

constexpr int64_t kT0 = 1'796'576'000;

auto Healthy() -> Console {
  return Console(ConsoleConfig{.hostname = "fw-edge-01"});
}

// The cell of the Overview with this label.
auto Cell(const json& overview, const std::string& label) -> json {
  for (const auto& c : overview["cells"]) {
    if (c["label"] == label) return c;
  }
  return json::object();
}

auto LiveText(const Console& c, const char* key) -> std::string {
  return c.Live()["text"].value(key, "(absent)");
}

// Three drops from two sources, as opcode 29 hands them over.
auto ThreeDrops(int64_t t) -> json {
  return json::array(
      {Event(1, t, "10.9.1.2", 22,
             "drop if pkt.proto == tcp and pkt.dst_port == 22", 14),
       Event(2, t, "10.9.1.2", 8080, "default drop", 15),
       Event(3, t, "10.9.1.7", 9999, "default drop", 15)});
}

auto WithDrops(Console* c, int64_t t) -> void {
  c->Ingest(FirstTick(t));
  auto in = Tick(t + 1);
  in.drops = Ok(Drops(ThreeDrops(t + 1), 3, 3));
  c->Ingest(std::move(in));
}

TEST(Format, NumbersAsAnOperatorReadsThem) {
  EXPECT_EQ(FormatCount(0), "0");
  EXPECT_EQ(FormatCount(1842), "1,842");
  EXPECT_EQ(FormatCount(1000000), "1,000,000");
  EXPECT_EQ(FormatRate(48200), "48,200/s");
  EXPECT_EQ(FormatRate(4820), "4,820/s");
  EXPECT_EQ(FormatRate(312), "312/s");
  EXPECT_EQ(FormatRate(0.44), "0.4/s");
  EXPECT_EQ(FormatRate(0), "0/s");
  EXPECT_EQ(FormatBits(412e6), "412 Mb/s");
  EXPECT_EQ(FormatBits(1.5e9), "1.5 Gb/s");
  EXPECT_EQ(FormatBits(900), "900 b/s");
  EXPECT_EQ(FormatDuration(41), "41s");
  EXPECT_EQ(FormatDuration(200), "3m 20s");
  EXPECT_EQ(FormatDuration(600), "10m");
  EXPECT_EQ(FormatDuration(7200), "2h");
  EXPECT_EQ(FormatAge(59), "59s");
  EXPECT_EQ(FormatAge(125), "2m");
  EXPECT_EQ(FormatAge(3 * 86400 + 5), "3d");
  EXPECT_EQ(FormatDuration(12 * 86400 + 4 * 3600 + 5), "12d 4h");
  // No rate is a dash, never a zero.
  EXPECT_EQ(FormatRate(std::nan("")), "–");
  EXPECT_EQ(FormatBytes(12902400), "12.3 MiB");
}

TEST(Format, NumbersAsTheReaderOfThePageChose) {
  // A request's format (einheit-ui's numbers::Current) is what every
  // formatter of the console writes with.
  ui::numbers::ScopedFormat compact(
      {.style = "compact", .group = ".", .bytes = "decimal"});
  EXPECT_EQ(FormatCount(1842), "1,8k");
  EXPECT_EQ(FormatCount(999950), "1,0M");
  EXPECT_EQ(FormatCount(999), "999");
  EXPECT_EQ(FormatRate(48200), "48,2k/s");
  EXPECT_EQ(FormatRate(7.083), "7,1/s");
  EXPECT_EQ(FormatBits(412e6), "412 Mb/s");
  EXPECT_EQ(FormatBytes(12902400), "12,9 MB");
  ui::numbers::ScopedFormat grouped({.style = "grouped", .group = "."});
  EXPECT_EQ(FormatCount(1842), "1.842");
  EXPECT_EQ(FormatRate(48200), "48.200/s");
}

TEST(Format, ASparklineSkipsWhatWasNotMeasured) {
  EXPECT_EQ(SparkPoints({}, 70, 16), "");
  EXPECT_EQ(SparkPoints({1.0, std::nan("")}, 70, 16), "");
  EXPECT_EQ(SparkPoints({0.0, std::nan(""), 10.0}, 70, 16),
            "0.0,15.0 70.0,1.0");
}

TEST(Format, SpliceReplacesTheFirstMarkerOnly) {
  EXPECT_EQ(SpliceRaw("a <!--X--> b <!--X-->", "<!--X-->", "<i>"),
            "a <i> b <!--X-->");
  EXPECT_EQ(SpliceRaw("nothing", "<!--X-->", "<i>"), "nothing");
}

TEST(Shell, SixSectionsWithTheirLiveCounts) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  const auto shell = c.Shell("karl", NavRole::kViewer);
  ASSERT_EQ(shell["sections"].size(), 6U);
  std::vector<std::string> labels;
  for (const auto& s : shell["sections"]) labels.push_back(s["label"]);
  EXPECT_EQ(labels, (std::vector<std::string>{"Overview", "Traffic",
                                              "Policy", "Network",
                                              "Changes", "Settings"}));
  // Every change, whatever it touches: its own section, `g c`.
  EXPECT_EQ(shell["sections"][4]["href"], "/changes");
  EXPECT_EQ(shell["sections"][4]["key"], "c");
  ASSERT_EQ(shell["sections"][4]["items"].size(), 2U);
  EXPECT_EQ(shell["sections"][4]["items"][0]["href"], "/changes/pending");
  EXPECT_EQ(shell["sections"][4]["items"][1]["href"], "/changes/history");
  // What was System is Settings, at its own address, on the same key.
  EXPECT_EQ(shell["sections"][5]["href"], "/settings");
  EXPECT_EQ(shell["sections"][5]["key"], "s");
  // Policy: the builder first, then the editor and the record.
  std::vector<std::string> policy;
  for (const auto& i : shell["sections"][2]["items"]) {
    policy.push_back(i["label"]);
  }
  EXPECT_EQ(policy, (std::vector<std::string>{"Rules", "Forwards",
                                              "Tables", "Names", "Editor",
                                              "Loaded", "Counters"}));
  EXPECT_EQ(shell["sections"][2]["href"], "/policy/rules");
  const auto& traffic = shell["sections"][1]["items"];
  ASSERT_EQ(traffic.size(), 4U);
  EXPECT_EQ(traffic[1]["label"], "Connections");
  EXPECT_EQ(traffic[1]["count"], "5");
  // Leases is looked at every day, as Drops and Connections are.
  EXPECT_EQ(traffic[3]["label"], "Leases");
  EXPECT_EQ(traffic[3]["href"], "/traffic/leases");
  EXPECT_EQ(shell["node"]["name"], "fw-edge-01");
  EXPECT_EQ(shell["node"]["state"], "good");
  EXPECT_EQ(shell["user"]["initials"], "KA");
  EXPECT_FALSE(shell["pending"]["on"].get<bool>());
  // Every page, whoever reads it, can clear its search fields, and
  // keeps spelling and grammar checkers out of its code fields.
  // The time range picker, too, where a page shows a period.
  EXPECT_EQ(shell["scripts"],
            json::array({"/brand/search.js", "/brand/codefields.js",
                         "/brand/timerange.js"}));
  EXPECT_EQ(shell["styles"],
            json::array({"/brand/tools.css", "/brand/changes.css",
                         "/brand/search.css", "/brand/rules.css",
                         "/brand/timerange.css"}));
  // Read-only for every role: an admin sees what a viewer sees, but
  // for Logs, an operator's and an admin's (logs carry addresses and
  // user names).
  auto admin = c.Shell("root", NavRole::kAdmin)["sections"];
  // Settings by its address, not its place: Changes came before it.
  std::size_t at = 0;
  while (at < admin.size() && admin[at]["href"] != "/settings") ++at;
  ASSERT_LT(at, admin.size());
  auto& settings = admin[at]["items"];
  ASSERT_EQ(settings.back()["href"], "/settings/logs");
  settings.erase(settings.size() - 1);
  EXPECT_EQ(admin, shell["sections"]);
  EXPECT_EQ(c.Shell("op", NavRole::kOperator)["sections"][at]["items"]
                .back()["href"],
            "/settings/logs");
  EXPECT_EQ(ParseNavRole("admin"), NavRole::kAdmin);
  EXPECT_EQ(ParseNavRole("operator"), NavRole::kOperator);
  EXPECT_EQ(ParseNavRole("nonsense"), NavRole::kViewer);
}

TEST(Shell, TheStatusBarOfAHealthyBox) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  EXPECT_EQ(LiveText(c, "fd"), "fd connected");
  EXPECT_EQ(LiveText(c, "armed"), "armed 3/3 ports");
  EXPECT_EQ(LiveText(c, "policy"), "policy rules.fw f6bab8f in sync");
  EXPECT_EQ(LiveText(c, "version"), "f 0.15.1");
  EXPECT_EQ(LiveText(c, "uptime"), "up 1h 1m");
  EXPECT_EQ(LiveText(c, "n_rules"), "1 zone");
  EXPECT_EQ(LiveText(c, "n_counters"), "2");
  EXPECT_EQ(LiveText(c, "n_ifaces"), "3");
  // The counts as numbers too, for the page to write the reader's way.
  EXPECT_EQ(c.Live()["n"]["n_counters"], "2");
  EXPECT_EQ(c.Live()["n"]["n_ifaces"], "3");
  EXPECT_EQ(c.Live()["nk"]["n_drops"], "rate");
  EXPECT_EQ(c.Live()["state"]["fd"], "good");
  // The history says how much of it there is, and that it is memory.
  EXPECT_NE(LiveText(c, "history").find("in memory"), std::string::npos);
}

TEST(Shell, FdNotAnsweringSaysWhyAndClaimsNothingElse) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  auto in = DownTick(kT0 + 1, "the control socket /run/f/control.sock is "
                              "root's (0600) and this runs as www-data");
  in.status["reason"] = "permission_denied";
  c.Ingest(std::move(in));
  const auto live = c.Live();
  EXPECT_EQ(live["state"]["fd"], "bad");
  EXPECT_EQ(live["state"]["node"], "bad");
  EXPECT_NE(LiveText(c, "fd").find("fd not connected: the control socket"),
            std::string::npos);
  EXPECT_EQ(live["reason"], "permission_denied");
  // Not "armed 0/0", not "0 connections": unknown is not zero.
  EXPECT_EQ(LiveText(c, "armed"), "armed unknown");
  EXPECT_EQ(LiveText(c, "n_conns"), "");
  // ...and no number stands in for it either.
  EXPECT_FALSE(live["n"].contains("n_conns"));
  EXPECT_EQ(LiveText(c, "policy"), "policy unknown");
  EXPECT_EQ(c.Shell("", NavRole::kViewer)["node"]["title"],
            LiveText(c, "fd"));
}

TEST(Shell, APolicyFileThatDiffersFromWhatIsLoadedIsSaid) {
  auto c = Healthy();
  auto in = FirstTick(kT0);
  in.source = fixture::Source(std::string(64, 'a'));
  c.Ingest(std::move(in));
  EXPECT_EQ(LiveText(c, "policy"),
            "policy rules.fw f6bab8f loaded, the file differs");
  EXPECT_EQ(c.Live()["state"]["policy"], "warn");
  EXPECT_EQ(c.Live()["state"]["node"], "warn");
  EXPECT_EQ(Cell(c.Overview("1h"), "Policy")["value"], "Differs");
}

TEST(Shell, AFileTheDashboardMayNotReadIsNotCalledInSync) {
  auto c = Healthy();
  auto in = FirstTick(kT0);
  in.source = PolicySource{};
  c.Ingest(std::move(in));
  EXPECT_EQ(LiveText(c, "policy"), "policy rules.fw f6bab8f loaded");
  EXPECT_EQ(Cell(c.Overview("1h"), "Policy")["value"], "Loaded");
}

TEST(Shell, AnUnconfirmedPolicyShowsItsCountdown) {
  auto c = Healthy();
  auto in = FirstTick(kT0);
  in.status["policy_unconfirmed"] = true;
  in.status["policy_pending"] = "v2";
  in.status["policy_revert_to"] = "v1";
  in.status["policy_revert_in_s"] = 252;
  c.Ingest(std::move(in));
  const auto live = c.Live();
  EXPECT_TRUE(live["show"]["pending"].get<bool>());
  EXPECT_NE(LiveText(c, "pending").find("reverts to v1 in 4:12"),
            std::string::npos);
  EXPECT_EQ(live["state"]["node"], "warn");
  const auto cell = Cell(c.Overview("1h"), "Pending change");
  EXPECT_EQ(c.RevertInS(), 252);
  EXPECT_EQ(Healthy().RevertInS(), -1);
  EXPECT_EQ(cell["value"], "Unconfirmed");
  EXPECT_EQ(cell["note"], "reverts in 4:12");
  EXPECT_EQ(cell["state"], "warn");
}

TEST(Shell, TheLoginPageIsToldStateAndNothingElse) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  auto ok = c.LoginInfo();
  EXPECT_EQ(ok["host"], "fw-edge-01");
  EXPECT_EQ(ok["version"], "f 0.15.1");
  EXPECT_EQ(ok["state_text"], "");

  auto part = Healthy();
  auto in = FirstTick(kT0);
  in.zones.body[1]["attached"] = json::array();
  in.zones.body[1]["attached_count"] = 0;
  part.Ingest(std::move(in));
  EXPECT_EQ(part.LoginInfo()["state_text"],
            "NOT filtering on 1 of 3 ports.");

  auto down = Healthy();
  down.Ingest(DownTick(kT0, "the control socket /run/f/control.sock is "
                            "root's (0600) and this runs as www-data"));
  const auto info = down.LoginInfo();
  EXPECT_EQ(info["state_text"], "The firewall daemon is not answering.");
  // A stranger learns that it is down, not where its socket is, whose
  // it is, or which version to look up.
  const auto all = info.dump();
  EXPECT_EQ(all.find("control.sock"), std::string::npos);
  EXPECT_EQ(all.find("www-data"), std::string::npos);
  EXPECT_EQ(info["version"], "");
  for (const auto& [k, v] : ok.items()) {
    EXPECT_TRUE(k == "host" || k == "version" || k == "state_text" ||
                k == "password_rule")
        << k;
  }
}

TEST(Shell, AnEntryThatIsOffIsNotInTheNavigation) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  const auto slugs = [](const json& shell) {
    std::vector<std::string> out;
    for (const auto& s : shell["sections"]) {
      out.push_back(s["slug"].get<std::string>());
      for (const auto& i : s["items"]) {
        out.push_back(i["slug"].get<std::string>());
      }
    }
    return out;
  };
  const auto has = [](const std::vector<std::string>& v, const char* s) {
    return std::find(v.begin(), v.end(), s) != v.end();
  };
  // policy-edit off: Rules, Forwards, Editor and Changes are gone,
  // what is read stays, and the section leads to the first entry that
  // is there.
  const auto shell = c.Shell("karl", NavRole::kAdmin, [](auto slug) {
    return slug != "policy.rules" && slug != "policy.forwards" &&
           slug != "policy.editor" && slug != "policy.changes";
  });
  const auto nav = slugs(shell);
  EXPECT_FALSE(has(nav, "policy.rules"));
  EXPECT_FALSE(has(nav, "policy.forwards"));
  EXPECT_FALSE(has(nav, "policy.editor"));
  EXPECT_FALSE(has(nav, "policy.changes"));
  EXPECT_TRUE(has(nav, "policy.loaded"));
  EXPECT_TRUE(has(nav, "policy.counters"));
  for (const auto& s : shell["sections"]) {
    if (s["slug"] == "policy") EXPECT_EQ(s["href"], "/policy/tables");
  }
  // A section with nothing left in it is gone; one that is a page of
  // its own (System, Overview) never is.
  const auto none = slugs(c.Shell("karl", NavRole::kAdmin, [](auto slug) {
    return !std::string_view(slug).starts_with("network.");
  }));
  EXPECT_FALSE(has(none, "network"));
  EXPECT_TRUE(has(none, "system"));
  EXPECT_TRUE(has(none, "overview"));
  // Settings is a page of its own with five more under it, Access
  // first: it keeps its address, and stays when what is under it is
  // filtered out. Nothing under it is the signed-in user's own: that
  // is My account, in the account menu.
  for (const auto& sec : c.Shell("karl", NavRole::kAdmin)["sections"]) {
    if (sec["slug"] != "system") continue;
    EXPECT_EQ(sec["href"], "/settings");
    ASSERT_EQ(sec["items"].size(), 5U);
    EXPECT_EQ(sec["items"][0]["href"], "/settings/access");
    EXPECT_EQ(sec["items"][0]["label"], "Access");
    EXPECT_EQ(sec["items"][1]["href"], "/settings/backup");
    EXPECT_EQ(sec["items"][2]["href"], "/settings/updates");
    EXPECT_EQ(sec["items"][3]["href"], "/settings/monitoring");
    EXPECT_EQ(sec["items"][4]["href"], "/settings/logs");
    for (const auto& i : sec["items"]) {
      EXPECT_LE(i["label"].get<std::string>().size(), 14U) << i["label"];
      EXPECT_FALSE(i["href"].get<std::string>().starts_with("/account"));
    }
  }
  // A viewer reads Settings, Access too.
  for (const auto& sec : c.Shell("vic", NavRole::kViewer)["sections"]) {
    if (sec["slug"] != "system") continue;
    EXPECT_EQ(sec["items"][0]["href"], "/settings/access");
  }
  const auto bare = c.Shell("karl", NavRole::kAdmin, [](auto slug) {
    return slug != "system.access" && slug != "system.backup" &&
           slug != "system.updates" && slug != "system.history" &&
           slug != "system.monitoring" && slug != "system.logs";
  });
  bool settings = false;
  for (const auto& sec : bare["sections"]) {
    if (sec["slug"] != "system") continue;
    settings = true;
    EXPECT_EQ(sec["href"], "/settings");
    EXPECT_TRUE(sec["items"].empty());
  }
  EXPECT_TRUE(settings);
  // The services of the network have an entry each.
  const auto all = slugs(c.Shell("karl", NavRole::kViewer));
  for (const char* slug : {"network.dns", "network.ntp", "network.routes",
                           "network.logging", "system.backup"}) {
    EXPECT_TRUE(has(all, slug)) << slug;
  }
  // With no predicate nothing is filtered.
  EXPECT_TRUE(has(slugs(c.Shell("karl", NavRole::kAdmin)), "policy.rules"));
}

TEST(Sampler, RulesAreAskedAtStartAndAfterEveryReload) {
  auto c = Healthy();
  EXPECT_TRUE(c.WantsRules(fixture::Status()));
  EXPECT_FALSE(c.WantsRules(json{{"connected", false}}));
  c.Ingest(FirstTick(kT0));
  EXPECT_FALSE(c.WantsRules(fixture::Status()));
  EXPECT_EQ(c.SourcePath(), "/etc/f/rules.fw");
  auto reloaded = fixture::Status();
  reloaded["reloads"]["last_ok_s"] = 2000;
  EXPECT_TRUE(c.WantsRules(reloaded));
  // A window that ran out: fd went back to the bundle before it and
  // put the source back. That is no reload in fd's counters, and the
  // rules and the digest it has loaded are another policy's all the
  // same: without asking again the console says "the file differs" of
  // a file that is exactly what is loaded.
  auto expired = fixture::Status();
  expired["policy_last_change"] = {{"id", "c-1"}, {"state", "expired"}};
  EXPECT_TRUE(c.WantsRules(expired));
  auto reverted = fixture::Status();
  reverted["bundle"]["current"] = "20260101T000000Z";
  EXPECT_TRUE(c.WantsRules(reverted));
  auto opened = fixture::Status();
  opened["policy_unconfirmed"] = true;
  EXPECT_TRUE(c.WantsRules(opened));
  // Asked once after it, and then not again while nothing changes.
  auto in2 = Tick(kT0 + 1);
  in2.status = expired;
  in2.rules = FirstTick(kT0).rules;
  c.Ingest(std::move(in2));
  EXPECT_FALSE(c.WantsRules(expired));
  // An ask that failed is asked again.
  auto d = Healthy();
  auto in = Tick(kT0);
  in.rules = fixture::Down();
  d.Ingest(std::move(in));
  EXPECT_TRUE(d.WantsRules(fixture::Status()));
}

TEST(Overview, RatesComeFromCounterDeltas) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  // One reading is no rate.
  EXPECT_EQ(Cell(c.Overview("1h"), "Received")["value"], "–");
  c.Ingest(Tick(kT0 + 1));
  const auto o = c.Overview("1h");
  // Three ports at 1000 packets and 1 Mb a second each.
  EXPECT_EQ(Cell(o, "Received")["value"], "3,000/s");
  // The page writes it again the reader's way from these.
  EXPECT_EQ(Cell(o, "Received")["n"], "3000");
  EXPECT_EQ(Cell(o, "Received")["nk"], "rate");
  EXPECT_EQ(Cell(o, "Received")["note"], "3.0 Mb/s in");
  EXPECT_NE(Cell(o, "Received")["detail"].get<std::string>().find(
                "0 b/s out, on the filtered ports"),
            std::string::npos);
  ASSERT_EQ(o["ports"].size(), 3U);
  EXPECT_EQ(o["ports"][0]["name"], "eth0");
  EXPECT_EQ(o["ports"][0]["zone"], "wan");
  EXPECT_EQ(o["ports"][0]["link"], "10G");
  EXPECT_EQ(o["ports"][0]["rx_pps"], "1,000");
  EXPECT_EQ(o["ports"][0]["rx_pps_n"], "1000");
  EXPECT_EQ(o["ports"][0]["mode"], "native");
  EXPECT_EQ(o["ports"][2]["name"], "g1");
  EXPECT_EQ(o["ports"][2]["zone"], "guests");
  EXPECT_EQ(o["ports"][2]["mode"], "tcx");
}

TEST(Overview, TheStatusCellsOfAHealthyBox) {
  auto c = Healthy();
  WithDrops(&c, kT0);
  const auto o = c.Overview("1h");
  EXPECT_EQ(o["cells"].size(), 7U);
  EXPECT_EQ(Cell(o, "Datapath")["value"], "Armed");
  EXPECT_EQ(Cell(o, "Datapath")["state"], "good");
  EXPECT_EQ(Cell(o, "Datapath")["note"], "3 of 3 ports");
  EXPECT_EQ(Cell(o, "Datapath")["detail"],
            "3 of 3 ports, native XDP, tcx");
  EXPECT_EQ(Cell(o, "Policy")["value"], "In sync");
  EXPECT_EQ(Cell(o, "Connections")["value"], "5");
  EXPECT_EQ(Cell(o, "Learned tables")["value"], "3");
  EXPECT_EQ(Cell(o, "Learned tables")["note"], "banned 3, ttl 10m");
  EXPECT_EQ(Cell(o, "Pending change")["value"], "None");
  EXPECT_EQ(Cell(o, "Dropped")["note"], "3 in the last 1h");
}

TEST(Overview, AnUnattachedPortIsNotArmed) {
  auto c = Healthy();
  auto in = FirstTick(kT0);
  in.zones.body[1]["attached"] = json::array();
  in.zones.body[1]["attached_count"] = 0;
  c.Ingest(std::move(in));
  const auto o = c.Overview("1h");
  EXPECT_EQ(Cell(o, "Datapath")["value"], "Partly armed");
  EXPECT_EQ(Cell(o, "Datapath")["state"], "bad");
  EXPECT_EQ(o["ports"][1]["mode"], "not attached");
  EXPECT_EQ(LiveText(c, "armed"), "armed 2/3 ports");
  EXPECT_EQ(c.Live()["state"]["armed"], "bad");
}

TEST(Overview, DropsByRuleAndTheSourcesBehindThem) {
  auto c = Healthy();
  WithDrops(&c, kT0);
  const auto o = c.Overview("1h");
  const auto& bars = o["byrule"]["bars"];
  ASSERT_EQ(bars.size(), 2U);
  EXPECT_EQ(o["byrule"]["title"], "Drops by rule");
  EXPECT_EQ(bars[0]["label"], "guests · default drop :15");
  EXPECT_EQ(bars[0]["value"], "2");
  EXPECT_EQ(bars[0]["pct"], 100);
  EXPECT_EQ(bars[0]["note"], "66%");
  EXPECT_EQ(bars[1]["pct"], 50);
  EXPECT_EQ(o["byrule"]["zones"][0]["zone"], "guests");
  EXPECT_EQ(o["byrule"]["zones"][0]["pct"], 100);
  const auto& src = o["sources"]["rows"];
  ASSERT_EQ(src.size(), 2U);
  EXPECT_EQ(src[0]["src"], "10.9.1.2");
  EXPECT_EQ(src[0]["count"], "2");
  EXPECT_EQ(src[0]["to"], ":8080");
  EXPECT_EQ(src[0]["rule"], "default drop :15");
  EXPECT_EQ(src[0]["zone"], "guests");
}

TEST(Overview, APolicyThatRecordsNoDropsShowsItsCountersInstead) {
  auto c = Healthy();
  auto first = FirstTick(kT0);
  first.drops = Ok(Drops(json::array(), 0, 0, /*enabled=*/false));
  c.Ingest(std::move(first));
  auto second = Tick(kT0 + 1);
  second.drops = Ok(Drops(json::array(), 0, 0, /*enabled=*/false));
  c.Ingest(std::move(second));
  const auto o = c.Overview("1h");
  // Not "0/s": nothing measures it.
  EXPECT_EQ(Cell(o, "Dropped")["value"], "Not measured");
  EXPECT_FALSE(o["drops_measured"].get<bool>());
  EXPECT_EQ(o["byrule"]["title"], "Policy counters");
  ASSERT_EQ(o["byrule"]["bars"].size(), 2U);
  EXPECT_EQ(o["byrule"]["bars"][0]["label"], "wan · wan_total");
  EXPECT_EQ(o["byrule"]["bars"][0]["value"], "50");
  EXPECT_EQ(o["byrule"]["bars"][1]["value"], "0");
  EXPECT_EQ(o["sources"]["empty_title"], "Drop events are off");
  EXPECT_EQ(LiveText(c, "n_drops"), "off");
}

TEST(Overview, WithFdGoneEveryPanelSaysSo) {
  auto c = Healthy();
  c.Ingest(DownTick(kT0));
  const auto o = c.Overview("1h");
  EXPECT_FALSE(o["connected"].get<bool>());
  EXPECT_EQ(Cell(o, "Datapath")["value"], "Unknown");
  EXPECT_EQ(Cell(o, "Datapath")["state"], "bad");
  EXPECT_NE(Cell(o, "Datapath")["note"].get<std::string>().find(
                "no control socket"),
            std::string::npos);
  EXPECT_EQ(Cell(o, "Connections")["value"], "Unknown");
  EXPECT_EQ(Cell(o, "Dropped")["value"], "Unknown");
  EXPECT_EQ(Cell(o, "Learned tables")["value"], "Unknown");
  // Not "None": nobody could ask whether a change is pending.
  EXPECT_EQ(Cell(o, "Pending change")["value"], "Unknown");
  EXPECT_EQ(o["byrule"]["empty_title"], "fd is not answering");
  EXPECT_EQ(o["sources"]["empty_title"], "fd is not answering");
  EXPECT_TRUE(o["ports"].empty());
  EXPECT_NE(o["ports_empty"].get<std::string>().find("cannot read"),
            std::string::npos);
}

TEST(Overview, ThePortsOutliveAnFdThatWentAway) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  auto in = DownTick(kT0 + 1);
  in.ifaces = Tick(kT0 + 1).ifaces;
  c.Ingest(std::move(in));
  const auto o = c.Overview("1h");
  // The interfaces still count, and the page still says fd is gone.
  ASSERT_EQ(o["ports"].size(), 3U);
  EXPECT_EQ(o["ports"][0]["rx_pps"], "1,000");
  EXPECT_EQ(Cell(o, "Datapath")["value"], "Unknown");
}

TEST(Overview, ReloadsAreLoggedAsTheyAreSeen) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  auto o = c.Overview("1h");
  // What status said at first sight: fd's start, and its last reload.
  ASSERT_EQ(o["reloads"].size(), 2U);
  EXPECT_EQ(o["reloads"][0]["result"], "reloaded");
  EXPECT_EQ(o["reloads"][0]["policy"], "f6bab8f");
  EXPECT_EQ(o["reloads"][1]["result"], "fd started");
  EXPECT_EQ(o["reloads"][1]["detail"], "f 0.15.1");

  auto failed = Tick(kT0 + 5);
  failed.status["reloads"]["compile_failed"] = 1;
  failed.status["reloads"]["last_attempt_s"] = kT0 + 4;
  failed.status["reloads"]["last_error"] = "rules.fw:7: unknown field";
  c.Ingest(std::move(failed));
  o = c.Overview("1h");
  ASSERT_EQ(o["reloads"].size(), 3U);
  EXPECT_EQ(o["reloads"][0]["result"], "compile failed");
  EXPECT_EQ(o["reloads"][0]["state"], "bad");
  EXPECT_EQ(o["reloads"][0]["detail"], "rules.fw:7: unknown field");

  // The same status again is not another reload.
  auto same = Tick(kT0 + 6);
  same.status["reloads"]["compile_failed"] = 1;
  c.Ingest(std::move(same));
  EXPECT_EQ(c.Overview("1h")["reloads"].size(), 3U);

  // Tallies that start again are another fd.
  auto fresh = Tick(kT0 + 9);
  fresh.status["reloads"]["ok"] = 0;
  fresh.status["uptime_s"] = 2;
  c.Ingest(std::move(fresh));
  EXPECT_EQ(c.Overview("1h")["reloads"][0]["result"], "fd restarted");
}

TEST(Plot, SeriesShareOneTimeAxisAndGapsAreNull) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  c.Ingest(Tick(kT0 + 1));
  c.Ingest(Tick(kT0 + 2));
  const auto p = c.Plot("throughput", "15m");
  EXPECT_EQ(p["range"], "15m");
  ASSERT_EQ(p["series"].size(), 2U);
  EXPECT_EQ(p["series"][0]["key"], "rx_pps");
  EXPECT_EQ(p["series"][1]["key"], "drop_pps");
  const auto n = p["t"].size();
  EXPECT_EQ(n, 900U);
  EXPECT_EQ(p["series"][0]["values"].size(), n);
  EXPECT_EQ(p["series"][1]["values"].size(), n);
  EXPECT_EQ(p["t"][n - 1], kT0 + 2);
  EXPECT_EQ(p["series"][0]["values"][n - 1], 3000.0);
  // The first reading has no rate, and nothing before it existed.
  EXPECT_TRUE(p["series"][0]["values"][n - 3].is_null());
  EXPECT_TRUE(p["series"][0]["values"][0].is_null());
  // Whatever the range word, the answer is a range that exists.
  EXPECT_EQ(c.Plot("throughput", "bogus")["range"], "1h");
  EXPECT_EQ(c.Plot("drops", "")["range"], "15m");
  EXPECT_EQ(c.Plot("drops", "")["series"].size(), 1U);
}

TEST(Plot, APeriodThatEndedIsDrawnWhereItWas) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  for (int i = 1; i <= 600; ++i) c.Ingest(Tick(kT0 + i));
  // Five minutes that ended five minutes ago, as an ISO pair.
  const auto p = c.Plot("throughput", "", "", IsoUtc(kT0 + 200),
                        IsoUtc(kT0 + 500));
  EXPECT_EQ(p["live"], false);
  EXPECT_EQ(p["range"], "");
  EXPECT_EQ(p["from"], IsoUtc(kT0 + 200));
  EXPECT_EQ(p["to"], IsoUtc(kT0 + 500));
  EXPECT_EQ(p["range_error"], "");
  const auto n = p["t"].size();
  EXPECT_EQ(n, 300U);
  EXPECT_EQ(p["t"][0], kT0 + 201);
  EXPECT_EQ(p["t"][n - 1], kT0 + 500);
  EXPECT_EQ(p["series"][0]["values"][n - 1], 3000.0);
  // Relative ends say the same.
  const auto r = c.Plot("throughput", "", "", "now-400s", "now-100s");
  EXPECT_EQ(r["t"][r["t"].size() - 1], kT0 + 500);
  EXPECT_EQ(r["to"], "now-1m40s");
  // The old word, and from/to that say it, are the same plot.
  EXPECT_EQ(c.Plot("throughput", "15m")["t"],
            c.Plot("throughput", "", "", "now-15m", "now")["t"]);
  EXPECT_EQ(c.Plot("throughput", "", "", "now-15m")["range"], "15m");
  // A period before the console ever sampled is gaps, at its length.
  const auto before = c.Plot("throughput", "", "", IsoUtc(kT0 - 7200),
                             IsoUtc(kT0 - 3600));
  EXPECT_EQ(before["t"].size() * before["step_s"].get<size_t>(), 3600U);
  for (const auto& v : before["series"][0]["values"]) {
    EXPECT_TRUE(v.is_null());
  }
  // What cannot be read: the default, and why.
  const auto bad = c.Plot("drops", "", "", "now-1h", "now-2h");
  EXPECT_EQ(bad["range"], "15m");
  EXPECT_EQ(bad["range_error"], "the start is not before the end");
}

TEST(Plot, ThePickerIsToldThePeriodAndWhatIsKept) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  c.Ingest(Tick(kT0 + 1));
  const auto tr = c.RangeOf("24h", "", "", 900);
  EXPECT_EQ(tr["from"], "now-24h");
  EXPECT_EQ(tr["to"], "now");
  EXPECT_EQ(tr["live"], true);
  EXPECT_EQ(tr["words"], "Last 24 hours");
  EXPECT_EQ(tr["until"], kT0 + 1);
  // The oldest second a series holds: the minute the console began in
  // (its coarsest tier's first bucket).
  EXPECT_EQ(tr["oldest_s"], kT0 - kT0 % 60);
  EXPECT_EQ(tr["longest_s"], 365 * 86400);
  EXPECT_FALSE(tr["zone"].get<std::string>().empty());
  EXPECT_EQ(c.RangeOf("", "", "", 900)["from"], "now-15m");
  EXPECT_NE(c.RangeOf("", "junk", "", 900)["error"], "");
  // A year at most.
  EXPECT_EQ(c.RangeOf("", "now-3y", "", 900)["from"], "now-1y");
}

TEST(Plot, OnePortOverAYearIsAThousandPointsAtMost) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  c.Ingest(Tick(kT0 + 1));
  c.Ingest(Tick(kT0 + 2));
  const auto subjects = c.PlotSubjects();
  ASSERT_FALSE(subjects.empty());
  EXPECT_EQ(subjects[0]["value"], "");
  std::string port;
  for (const auto& s : subjects) {
    const auto v = s["value"].get<std::string>();
    if (v.starts_with("port:")) port = v;
  }
  ASSERT_FALSE(port.empty());
  for (const char* range : {"1h", "24h", "7d", "30d", "1y"}) {
    const auto p = c.Plot("throughput", range, port);
    EXPECT_EQ(p["range"], range);
    EXPECT_EQ(p["of"], port);
    EXPECT_EQ(p["measured"], "port");
    ASSERT_EQ(p["series"].size(), 2U) << range;
    EXPECT_LE(p["t"].size(), kPlotPoints) << range;
    EXPECT_EQ(p["series"][0]["values"].size(), p["t"].size()) << range;
    // Every range spans what it says, even from a day kept in memory.
    const auto span = p["t"].back().get<int64_t>() -
                      p["t"][0].get<int64_t>() +
                      p["step_s"].get<int64_t>();
    EXPECT_GE(span, ParseRange(range).span_s * 9 / 10) << range;
  }
  // The newest value of the port's series is its own rate.
  const auto p = c.Plot("throughput", "1h", port);
  const auto rx = p["series"][0]["values"];
  bool any = false;
  for (const auto& v : rx) any = any || !v.is_null();
  EXPECT_TRUE(any);
}

TEST(Plot, AConsoleWithAStoreMakesEverySeriesThere) {
  std::vector<std::string> made;
  ConsoleConfig cfg;
  cfg.make_series = [&](const std::string& name) {
    made.push_back(name);
    return Series(ShortTiers(1));
  };
  cfg.history_said = [] { return std::string("on disk, 1 MiB of 64 MiB"); };
  Console c(cfg);
  c.Ingest(FirstTick(kT0));
  EXPECT_NE(std::find(made.begin(), made.end(), "rx_pps"), made.end());
  EXPECT_NE(c.Live().dump().find("history on disk"), std::string::npos);
}

TEST(Plot, ACounterResetIsAGapInTheDropRate) {
  auto c = Healthy();
  auto a = FirstTick(kT0);
  a.drops = Ok(Drops(json::array(), 0, 1000));
  c.Ingest(std::move(a));
  auto b = Tick(kT0 + 1);
  b.drops = Ok(Drops(json::array(), 0, 1100));
  c.Ingest(std::move(b));
  // A reload: the tally restarts.
  auto r = Tick(kT0 + 2);
  r.drops = Ok(Drops(json::array(), 0, 5));
  c.Ingest(std::move(r));
  auto d = Tick(kT0 + 3);
  d.drops = Ok(Drops(json::array(), 0, 25));
  c.Ingest(std::move(d));
  const auto v = c.Plot("drops", "15m")["series"][0]["values"];
  const auto n = v.size();
  EXPECT_EQ(v[n - 3], 100.0);
  EXPECT_TRUE(v[n - 2].is_null());
  EXPECT_EQ(v[n - 1], 20.0);
}

TEST(Drops, EventsAreReadIncrementallyAndListedNewestFirst) {
  auto c = Healthy();
  EXPECT_EQ(c.DropCursor(), 0U);
  WithDrops(&c, kT0);
  EXPECT_EQ(c.DropCursor(), 3U);
  auto more = Tick(kT0 + 2);
  more.drops = Ok(Drops(
      json::array({Event(4, kT0 + 2, "10.9.1.9", 23, "default drop", 15)}),
      4, 4));
  c.Ingest(std::move(more));
  EXPECT_EQ(c.DropCursor(), 4U);
  const auto d = c.Drops({});
  EXPECT_EQ(d["state"], "ok");
  ASSERT_EQ(d["rows"].size(), 4U);
  EXPECT_EQ(d["rows"][0]["seq"], 4);
  EXPECT_EQ(d["rows"][3]["seq"], 1);
  EXPECT_EQ(d["rows"][3]["src"], "10.9.1.2:44334");
  EXPECT_EQ(d["rows"][3]["dst"], "10.9.1.1:22");
  EXPECT_EQ(d["rows"][3]["decided"],
            "drop if pkt.proto == tcp and pkt.dst_port == 22 :14");
  EXPECT_NE(d["foot"].get<std::string>().find("4 shown of 4 matching, 4 "
                                              "held"),
            std::string::npos);
  EXPECT_NE(d["foot"].get<std::string>().find("4 recorded"),
            std::string::npos);
}

TEST(Drops, AnFdThatStartedAgainNumbersFromOne) {
  auto c = Healthy();
  WithDrops(&c, kT0);
  auto fresh = Tick(kT0 + 5);
  fresh.drops = Ok(Drops(json::array(), 0, 0));
  c.Ingest(std::move(fresh));
  // Asking the new fd from 3 would skip its first three events.
  EXPECT_EQ(c.DropCursor(), 0U);
  auto again = Tick(kT0 + 6);
  again.drops = Ok(Drops(
      json::array({Event(1, kT0 + 6, "10.9.1.9", 23, "default drop", 15)}),
      1, 1));
  c.Ingest(std::move(again));
  EXPECT_EQ(c.Drops({})["rows"].size(), 4U);
}

TEST(Drops, FiltersNarrowAndCombine) {
  auto c = Healthy();
  WithDrops(&c, kT0);
  auto rows = [&c](DropFilter f) { return c.Drops(f)["rows"].size(); };
  EXPECT_EQ(rows({.srcs = {"10.9.1.2"}}), 2U);
  EXPECT_EQ(rows({.srcs = {"10.9.1.2", "10.9.1.7"}}), 3U);
  EXPECT_EQ(rows({.ports = {"22"}}), 1U);
  EXPECT_EQ(rows({.rules = {"15"}}), 2U);
  EXPECT_EQ(rows({.rules = {"DST_PORT == 22"}}), 1U);
  EXPECT_EQ(rows({.zones = {"wan"}}), 0U);
  EXPECT_EQ(rows({.zones = {"guests"}, .protos = {"tcp"}}), 3U);
  EXPECT_EQ(rows({.srcs = {"10.9.1.2"}, .ports = {"8080"}}), 1U);
  EXPECT_EQ(rows({.q = "default 9999"}), 1U);
  EXPECT_EQ(rows({.q = "G1 tc_ingress"}), 3U);
  EXPECT_EQ(rows({.dsts = {"10.9.1.1"}, .q = "nothing-like-this"}), 0U);
}

TEST(Drops, APeriodInTheAddressListsOnlyItsDrops) {
  auto c = Healthy();
  WithDrops(&c, kT0);
  auto later = Tick(kT0 + 600);
  later.drops = Ok(Drops(
      json::array({Event(4, kT0 + 600, "10.9.1.9", 23, "default drop", 15)}),
      4, 4));
  c.Ingest(std::move(later));
  auto rows = [&c](DropFilter f) { return c.Drops(f)["rows"].size(); };
  // No period in the address: every drop still held.
  EXPECT_EQ(rows({}), 4U);
  EXPECT_EQ(rows({.range = "1h"}), 4U);
  EXPECT_EQ(rows({.from = "now-5m"}), 1U);
  EXPECT_EQ(rows({.from = IsoUtc(kT0), .to = IsoUtc(kT0 + 60)}), 3U);
  EXPECT_EQ(rows({.from = IsoUtc(kT0), .to = IsoUtc(kT0 + 60),
                  .q = "8080"}),
            1U);
  EXPECT_EQ(c.Drops({.from = "now-5m"})["tr"]["from"], "now-5m");
  EXPECT_EQ(c.Drops({})["tr"]["from"], "now-15m");
}

TEST(Overview, AnEndedPeriodCountsItsOwnDrops) {
  auto c = Healthy();
  WithDrops(&c, kT0);
  auto later = Tick(kT0 + 600);
  later.drops = Ok(Drops(
      json::array({Event(4, kT0 + 600, "10.9.1.9", 23, "default drop", 15)}),
      4, 4));
  c.Ingest(std::move(later));
  const auto all = c.Overview("1h");
  EXPECT_EQ(all["sources"]["rows"].size(), 3U);
  EXPECT_EQ(all["byrule"]["tools"], "last 1h");
  const auto ended = c.Overview("", IsoUtc(kT0), IsoUtc(kT0 + 120));
  EXPECT_EQ(ended["sources"]["rows"].size(), 2U);
  EXPECT_EQ(ended["byrule"]["tools"], "this period");
  EXPECT_EQ(ended["tr"]["live"], false);
  const auto none = c.Overview("", IsoUtc(kT0 + 200), IsoUtc(kT0 + 300));
  EXPECT_EQ(none["sources"]["empty_title"], "No drops in this period");
}

// The zones answer of a box whose wan counts its verdicts.
auto CountingZones(uint64_t allowed, uint64_t dropped) -> json {
  auto zones = fixture::Zones();
  zones[0]["stats"] = {
      {"enabled", true},
      {"allowed", {{"packets", allowed}, {"bytes", allowed * 125}}},
      {"dropped", {{"packets", dropped}, {"bytes", dropped * 60}}}};
  zones[0]["drop_events"] = 100;
  zones[1]["stats"] = {{"enabled", false}};
  zones[1]["drop_events"] = 0;
  return zones;
}

TEST(Verdicts, AllowedAndDroppedAreShownWhereAZoneCountsThem) {
  auto c = Healthy();
  auto in = Tick(kT0 + 2);
  in.zones = Ok(CountingZones(1000, 10));
  c.Ingest(std::move(in));
  // One reading is no rate yet, and is not a zero.
  auto o = c.Overview("1h");
  EXPECT_TRUE(o["counting"].get<bool>());
  EXPECT_EQ(Cell(o, "Allowed")["note"], "counting from now");
  EXPECT_TRUE(Cell(o, "Received").empty());

  in = Tick(kT0 + 3);
  in.zones = Ok(CountingZones(3000, 510));
  c.Ingest(std::move(in));
  o = c.Overview("1h");
  EXPECT_EQ(Cell(o, "Allowed")["value"], "2,000/s");
  EXPECT_EQ(Cell(o, "Allowed")["note"], "2.0 Mb/s");
  EXPECT_EQ(Cell(o, "Dropped")["value"], "500/s");
  EXPECT_EQ(Cell(o, "Dropped")["note"], "20.0% of packets");
  const auto plot = c.Plot("traffic", "1h");
  EXPECT_EQ(plot["measured"], "verdicts");
  EXPECT_EQ(plot["series"][0]["label"], "allowed pkt/s");
  // The port of the zone that counts has its rates; lan's has a dash.
  const auto ports = o["ports"];
  EXPECT_EQ(ports[0]["zone_allowed"], "2,000");
  EXPECT_EQ(ports[0]["zone_allowed_n"], "2000");
  EXPECT_EQ(ports[0]["zone_dropped"], "500");
  EXPECT_TRUE(ports[0]["zone_counts"].get<bool>());
  EXPECT_EQ(ports[1]["zone_allowed"], "\u2013");
  EXPECT_FALSE(ports[1]["zone_counts"].get<bool>());

  // A reload starts the counters again: no negative rate, no spike.
  in = Tick(kT0 + 4);
  in.zones = Ok(CountingZones(5, 0));
  c.Ingest(std::move(in));
  // The card keeps the mean of what was measured; nothing went below
  // zero and nothing jumped.
  EXPECT_EQ(Cell(c.Overview("1h"), "Allowed")["value"], "2,000/s");
  for (const auto& v : c.Plot("traffic", "1h")["series"][0]["values"]) {
    if (v.is_number()) EXPECT_GE(v.get<double>(), 0.0);
  }
}

TEST(Verdicts, WithoutThemTheOverviewSaysWhatItMeasuresInstead) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  c.Ingest(Tick(kT0 + 1));
  const auto o = c.Overview("1h");
  EXPECT_FALSE(o["counting"].get<bool>());
  EXPECT_TRUE(Cell(o, "Allowed").empty());
  EXPECT_NE(Cell(o, "Received")["detail"].get<std::string>().find(
                "No zone counts its verdicts"),
            std::string::npos);
  EXPECT_EQ(c.Plot("traffic", "1h")["measured"], "interfaces");
  EXPECT_EQ(o["ports"][0]["zone_allowed"], "\u2013");
}

TEST(Drops, TcpFlagsAreAColumnWhenTheRecordsCarryThem) {
  auto c = Healthy();
  WithDrops(&c, kT0 + 2);
  // Records from before the flags: no column.
  EXPECT_FALSE(c.Drops({})["has_flags"].get<bool>());
  auto in = Tick(kT0 + 3);
  auto ev = Event(9, kT0 + 3, "198.51.100.7", 23, "default drop", 15,
                  "wan");
  ev["hook"] = "xdp";
  ev["endpoint"] = "";
  ev["ident"] = 0;
  ev["interface"] = "eth0";
  ev["tcp_flags"] = "syn";
  in.drops = Ok(Drops(json::array({ev}), 10, 4));
  c.Ingest(std::move(in));
  const auto d = c.Drops({});
  EXPECT_TRUE(d["has_flags"].get<bool>());
  EXPECT_EQ(d["rows"][0]["flags"], "syn");
  EXPECT_EQ(d["rows"][1]["flags"], "");
  const auto x = c.DropInspect(9);
  bool named = false, flagged = false;
  for (const auto& f : x["facts"]) {
    const auto v = f.value("v", f.value("value", std::string()));
    named = named || v.find("eth0 (zone") != std::string::npos;
    flagged = flagged || v.find("[syn]") != std::string::npos;
  }
  EXPECT_TRUE(named) << x["facts"].dump();
  EXPECT_TRUE(flagged) << x["facts"].dump();
}

TEST(Drops, TheKindsOfEmptyAreDifferentPages) {
  // fd not answering.
  auto down = Healthy();
  down.Ingest(DownTick(kT0));
  const auto d = down.Drops({});
  EXPECT_EQ(d["state"], "down");
  EXPECT_NE(d["empty_text"].get<std::string>().find("no control socket"),
            std::string::npos);

  // Answering, and the policy records nothing.
  auto off = Healthy();
  auto in = FirstTick(kT0);
  in.drops = Ok(Drops(json::array(), 0, 0, /*enabled=*/false));
  off.Ingest(std::move(in));
  const auto o = off.Drops({});
  EXPECT_EQ(o["state"], "off");
  EXPECT_EQ(o["empty_title"], "Drop events are off");
  // How to turn them on, for the zones this box has, in FWL.
  EXPECT_EQ(o["empty_code"],
            "zone wan = [eth0] { drop_events = on }\n"
            "zone lan = [lan0] { drop_events = on }\n"
            "endpoints guests { drop_events = on }");

  // Recording, and nothing was dropped.
  auto none = Healthy();
  none.Ingest(FirstTick(kT0));
  const auto n = none.Drops({});
  EXPECT_EQ(n["state"], "none");
  EXPECT_EQ(n["empty_title"], "No drops");

  // Drops held, and the filter matches none of them.
  auto some = Healthy();
  WithDrops(&some, kT0);
  const auto m = some.Drops({.srcs = {"192.0.2.1"}});
  EXPECT_EQ(m["state"], "nomatch");
  EXPECT_NE(m["empty_text"].get<std::string>().find("3 events are held"),
            std::string::npos);

  std::set<std::string> titles;
  for (const auto& page : {d, o, n, m}) {
    titles.insert(page["empty_title"].get<std::string>());
  }
  EXPECT_EQ(titles.size(), 4U);
}

TEST(Drops, WhatWasRecordedBeforeFdWentAwayStaysWithAWarning) {
  auto c = Healthy();
  WithDrops(&c, kT0);
  c.Ingest(DownTick(kT0 + 2));
  const auto d = c.Drops({});
  EXPECT_EQ(d["rows"].size(), 3U);
  EXPECT_TRUE(d["stale"].get<bool>());
  EXPECT_NE(d["stale_text"].get<std::string>().find("recorded before"),
            std::string::npos);
}

TEST(Drops, TheLogIsBounded) {
  Console c(ConsoleConfig{.max_drop_events = 2});
  WithDrops(&c, kT0);
  const auto d = c.Drops({});
  ASSERT_EQ(d["rows"].size(), 2U);
  EXPECT_EQ(d["rows"][0]["seq"], 3);
  EXPECT_FALSE(c.DropInspect(1)["found"].get<bool>());
  // The counts of the last day are not the log's to forget.
  EXPECT_EQ(c.Overview("1h")["byrule"]["bars"][0]["value"], "2");
}

TEST(Explain, ARuleIsQuotedFromTheFileWhenItIsWhatFdLoaded) {
  auto c = Healthy();
  WithDrops(&c, kT0);
  const auto x = c.DropInspect(1);
  ASSERT_TRUE(x["found"].get<bool>());
  EXPECT_EQ(x["title"], "10.9.1.2:44334 → 10.9.1.1:22");
  EXPECT_EQ(x["headline"], "Dropped by a rule");
  EXPECT_NE(x["prose"].get<std::string>().find("line 14 of rules.fw"),
            std::string::npos);
  const auto html = x["code_html"].get<std::string>();
  // Lines 11 to 16 are asked for; the file ends at 15.
  EXPECT_NE(html.find("<span class=\"c-code-no\">11</span>"),
            std::string::npos);
  EXPECT_NE(html.find("<span class=\"c-code-no\">15</span>"),
            std::string::npos);
  EXPECT_EQ(html.find("<span class=\"c-code-no\">10</span>"),
            std::string::npos);
  // The deciding line is the marked one, and it is highlighted FWL.
  EXPECT_NE(html.find("data-mark=\"drop\"><span class=\"c-code-no\">14"),
            std::string::npos);
  EXPECT_NE(html.find("<span class=\"e-tok-drop\">drop</span>"),
            std::string::npos);
  EXPECT_NE(html.find("<span class=\"e-tok-field\">pkt.dst_port</span>"),
            std::string::npos);
  EXPECT_EQ(x["code_from"], "rules.fw, as loaded (f6bab8f)");
  EXPECT_EQ(x["facts"][0]["k"], "packet");
  EXPECT_EQ(x["facts"][0]["v"], "tcp 10.9.1.2:44334 → 10.9.1.1:22");
  EXPECT_EQ(x["facts"][1]["v"],
            "g1 (zone guests), tc_ingress, identity 100");
  EXPECT_NE(x["facts"][3]["v"].get<std::string>().find(
                "rules.fw:14, 1 recorded drop in the last hour"),
            std::string::npos);
  EXPECT_EQ(x["cli"][0]["cmd"],
            "einheit-f set rule guests allow tcp 22 from 10.9.1.2");
  EXPECT_EQ(x["chips"][1]["chip"], "src=10.9.1.2");
  EXPECT_EQ(json::parse(x["raw"].get<std::string>())["seq"], 1);
}

TEST(Explain, TheDefaultIsNamedAsNoRuleHavingAllowedIt) {
  auto c = Healthy();
  WithDrops(&c, kT0);
  const auto x = c.DropInspect(3);
  EXPECT_EQ(x["headline"], "No rule allowed it");
  EXPECT_NE(x["prose"].get<std::string>().find(
                "the block's default on line 15"),
            std::string::npos);
  EXPECT_NE(x["code_html"].get<std::string>().find(
                "data-mark=\"drop\"><span class=\"c-code-no\">15"),
            std::string::npos);
}

TEST(Explain, ARejectIsNamedARejectAndNotADrop) {
  EXPECT_EQ(DropActionWord("reject if pkt.dst_port == 23"), "reject");
  EXPECT_EQ(DropActionWord("default reject"), "reject");
  EXPECT_EQ(DropActionWord("reject"), "reject");
  EXPECT_EQ(DropActionWord("drop if pkt.dst_port == 23"), "drop");
  EXPECT_EQ(DropActionWord("default drop"), "drop");
  EXPECT_EQ(DropActionWord(""), "drop");
  // A table that happens to be called rejected is not the action.
  EXPECT_EQ(DropActionWord("rejected"), "drop");

  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  auto in = Tick(kT0 + 1);
  in.drops = Ok(Drops(
      json::array({Event(1, kT0 + 1, "10.9.1.2", 23,
                         "reject if pkt.dst_port == 23", 99),
                   Event(2, kT0 + 1, "10.9.1.3", 81, "default reject",
                         98)}),
      2, 2));
  c.Ingest(std::move(in));
  const auto x = c.DropInspect(1);
  EXPECT_EQ(x["act"], "reject");
  EXPECT_EQ(x["headline"], "Rejected by a rule");
  EXPECT_NE(x["prose"].get<std::string>().find("answers its sender"),
            std::string::npos);
  const auto html = x["code_html"].get<std::string>();
  EXPECT_NE(html.find("data-mark=\"reject\""), std::string::npos);
  EXPECT_NE(html.find("<span class=\"e-tok-reject\">reject</span>"),
            std::string::npos);
  EXPECT_EQ(html.find("data-mark=\"drop\""), std::string::npos);
  const auto d = c.DropInspect(2);
  EXPECT_EQ(d["act"], "reject");
  EXPECT_EQ(d["headline"], "No rule allowed it");
  EXPECT_NE(d["prose"].get<std::string>().find("rejected it"),
            std::string::npos);
  // And a drop is still a drop.
  auto plain = Healthy();
  WithDrops(&plain, kT0);
  EXPECT_EQ(plain.DropInspect(1)["act"], "drop");
}

TEST(Explain, AFileThatIsNotWhatIsLoadedIsNeverQuoted) {
  // The file changed after the load: its line 14 is some other text.
  auto c = Healthy();
  auto in = FirstTick(kT0);
  in.source = fixture::Source(std::string(64, 'b'));
  in.source->lines[13] = "allow  # edited, not loaded";
  c.Ingest(std::move(in));
  auto t = Tick(kT0 + 1);
  t.drops = Ok(Drops(ThreeDrops(kT0 + 1), 3, 3));
  c.Ingest(std::move(t));
  const auto x = c.DropInspect(1);
  const auto html = x["code_html"].get<std::string>();
  EXPECT_EQ(html.find("edited"), std::string::npos);
  // `guests` is an endpoints zone and opcode 13 lists none of its
  // rules, so what is left is the rule as the event itself names it.
  EXPECT_NE(html.find("<span class=\"c-code-no\">14</span>"),
            std::string::npos);
  EXPECT_NE(html.find("e-tok-drop"), std::string::npos);
  EXPECT_EQ(x["code_from"], "the rule as the drop event names it");
}

TEST(Explain, WithoutTheFileAZonesRulesComeFromWhatFdLoaded) {
  auto c = Healthy();
  auto in = FirstTick(kT0);
  in.source = PolicySource{};
  c.Ingest(std::move(in));
  auto t = Tick(kT0 + 1);
  t.drops = Ok(Drops(
      json::array({Event(1, kT0 + 1, "203.0.113.9", 443,
                         "drop if pkt.src_ip in banned", 5, "wan"),
                   Event(2, kT0 + 1, "203.0.113.9", 81, "default drop", 9,
                         "wan")}),
      2, 2));
  c.Ingest(std::move(t));
  const auto x = c.DropInspect(1);
  const auto html = x["code_html"].get<std::string>();
  EXPECT_NE(html.find("data-mark=\"drop\"><span class=\"c-code-no\">5"),
            std::string::npos);
  EXPECT_NE(html.find("<span class=\"c-code-no\">4</span>"),
            std::string::npos);
  EXPECT_NE(html.find("<span class=\"c-code-no\">7</span>"),
            std::string::npos);
  EXPECT_NE(x["code_from"].get<std::string>().find(
                "zone wan's rules as fd loaded them"),
            std::string::npos);
  // The rule reads a learned table: lifting the ban is the next step.
  EXPECT_EQ(x["cli"][1]["cmd"],
            "einheit-f table forget banned 203.0.113.9");
  // The default is the line after the last rule.
  const auto def = c.DropInspect(2)["code_html"].get<std::string>();
  EXPECT_NE(def.find("data-mark=\"drop\"><span class=\"c-code-no\">9"),
            std::string::npos);
  EXPECT_NE(def.find("<span class=\"e-tok-keyword\">default</span>"),
            std::string::npos);
}

TEST(Explain, ADropOfAnotherCompilationNamesNoRule) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  auto t = Tick(kT0 + 1);
  t.drops = Ok(Drops(
      json::array({Event(1, kT0 + 1, "10.9.1.2", 22, "", 0)}), 1, 1));
  c.Ingest(std::move(t));
  const auto x = c.DropInspect(1);
  EXPECT_EQ(x["headline"], "Dropped by a policy that is no longer loaded");
  EXPECT_FALSE(x["has_code"].get<bool>());
  EXPECT_EQ(c.Drops({})["rows"][0]["named"], false);
}

TEST(Explain, AnEventThatIsGoneSaysSo) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  const auto x = c.DropInspect(77);
  EXPECT_FALSE(x["found"].get<bool>());
  EXPECT_NE(x["message"].get<std::string>().find("no longer held"),
            std::string::npos);
}

auto Conntrack() -> json {
  return json::parse(R"([
    {"proto": "tcp", "src": "172.17.0.3", "dst": "146.75.122.132",
     "src_port": 47670, "dst_port": 80, "state": "half-closed",
     "delivered": true, "packets": 1402, "last_seen_ns": 5000000000},
    {"proto": "udp", "src": "172.17.0.3", "dst": "192.168.0.1",
     "src_port": 46522, "dst_port": 53, "state": "established",
     "delivered": false, "packets": 2, "last_seen_ns": 9000000000}
  ])");
}

TEST(Connections, RowsFiltersAndTheRawReply) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  const auto all = c.Connections(Ok(Conntrack()), {}, 10'000'000'000ULL);
  EXPECT_EQ(all["state"], "ok");
  ASSERT_EQ(all["rows"].size(), 2U);
  // Most recently seen first.
  EXPECT_EQ(all["rows"][0]["proto"], "udp");
  EXPECT_EQ(all["rows"][0]["idle"], "1s");
  EXPECT_EQ(all["rows"][0]["delivered"], "not yet");
  EXPECT_EQ(all["rows"][1]["packets"], "1,402");
  EXPECT_EQ(all["rows"][1]["idle"], "5s");
  EXPECT_EQ(json::parse(all["rows"][1]["raw"].get<std::string>())
                ["dst_port"],
            80);
  EXPECT_EQ(all["foot"], "2 shown of 2 matching, 2 tracked");
  auto n = [&c](RowFilter f) {
    return c.Connections(Ok(Conntrack()), f, 0)["rows"].size();
  };
  EXPECT_EQ(n({.protos = {"udp"}}), 1U);
  EXPECT_EQ(n({.states = {"half-closed"}}), 1U);
  // A port is either end's.
  EXPECT_EQ(n({.ports = {"53"}}), 1U);
  EXPECT_EQ(n({.ports = {"47670"}}), 1U);
  EXPECT_EQ(n({.q = "146.75 tcp"}), 1U);
  EXPECT_EQ(c.Connections(Ok(Conntrack()), {.q = "zzz"}, 0)["state"],
            "nomatch");
}

TEST(Connections, EmptyBecauseNothingIsTrackedIsNotEmptyBecauseFdIsGone) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  const auto none = c.Connections(Ok(json::array()), {}, 0);
  EXPECT_EQ(none["state"], "none");
  EXPECT_EQ(none["empty_title"], "No tracked connections");
  const auto down =
      c.Connections(fixture::Down("fd is not answering"), {}, 0);
  EXPECT_EQ(down["state"], "down");
  EXPECT_EQ(down["empty_text"], "fd is not answering");

  auto untracked = Healthy();
  auto in = FirstTick(kT0);
  in.status["conntrack"]["enabled"] = false;
  untracked.Ingest(std::move(in));
  EXPECT_EQ(untracked.Connections(Ok(json::array()), {}, 0)["empty_title"],
            "Connections are not tracked");
  EXPECT_EQ(Cell(untracked.Overview("1h"), "Connections")["value"], "Off");
}

TEST(Nat, TranslationsAndAPolicyThatHasNone) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  const auto none = c.Nat(Ok(json{{"translations", json::array()}}), {});
  EXPECT_EQ(none["state"], "none");
  EXPECT_EQ(none["empty_title"], "This policy translates nothing");
  const auto body = json::parse(R"({
    "translations": [{"proto": "tcp", "type": "snat",
      "orig_src": "93.184.216.34", "orig_dst": "198.51.100.9",
      "orig_src_port": 80, "orig_dst_port": 12345,
      "new_addr": "10.0.0.5", "new_port": 12345, "idle_s": 75}],
    "masq_sources": [{"zone": "lan", "address": "198.51.100.9"}]
  })");
  const auto some = c.Nat(Ok(body), {});
  ASSERT_EQ(some["rows"].size(), 1U);
  EXPECT_EQ(some["rows"][0]["to"], "10.0.0.5:12345");
  EXPECT_EQ(some["rows"][0]["idle"], "1m 15s");
  EXPECT_NE(some["foot"].get<std::string>().find(
                "masquerade lan → 198.51.100.9"),
            std::string::npos);
  EXPECT_EQ(c.Nat(Ok(body), {.states = {"dnat"}})["state"], "nomatch");
  EXPECT_EQ(c.Nat(fixture::Down(), {})["state"], "down");
}

TEST(System, WhatIsRunningAndWhatIsRemembered) {
  auto c = Healthy();
  c.Ingest(FirstTick(kT0));
  const auto s = c.System("karl", "admin");
  // Short labels and short values; what is long is behind "more".
  EXPECT_EQ(s["fd"][0]["k"], "Version");
  EXPECT_EQ(s["fd"][0]["v"], "0.15.1");
  EXPECT_EQ(s["fd"][0]["sub"], "c43eb3f6");
  EXPECT_EQ(s["account"][0]["v"], "karl");
  EXPECT_EQ(s["account"][1]["word"], "admin");
  EXPECT_EQ(s["account"][2]["v"], "the policy");
  EXPECT_NE(s["account"][2]["more"].get<std::string>().find("the policy"),
            std::string::npos);
  EXPECT_NE(c.System("vic", "viewer")["account"][2]["more"]
                .get<std::string>()
                .find("nothing: a viewer looks"),
            std::string::npos);
  EXPECT_NE(s["ui"][1]["more"].get<std::string>().find("lost when the "
                                                       "dashboard restarts"),
            std::string::npos);
  // A moment is a time the page writes in the reader's way.
  EXPECT_EQ(s["ui"][2]["k"], "Since");
  EXPECT_GT(s["ui"][2]["ts"].get<int64_t>(), 0);
  for (const auto& panel : {s["fd"], s["ui"], s["account"]}) {
    for (const auto& row : panel) {
      const auto k = row["k"].get<std::string>();
      EXPECT_LE(k.size(), 12u) << k;
      EXPECT_TRUE(std::isupper(static_cast<unsigned char>(k[0]))) << k;
      EXPECT_LE(row["v"].get<std::string>().size(), 24u) << k;
    }
  }
  auto d = Healthy();
  auto in = DownTick(kT0);
  in.status["reason"] = "socket_missing";
  d.Ingest(std::move(in));
  const auto down = d.System("", "");
  EXPECT_EQ(down["fd"][0]["word"], "down");
  EXPECT_EQ(down["fd"][2]["v"], "socket_missing");
}

TEST(System, ABundleTheInstalledFwlCompiledAgainIsSaid) {
  // fwd compiled the running bundle again at its start (f/recompile.h).
  auto row = [](const json& panel) -> json {
    for (const auto& r : panel) {
      if (r["k"] == "Recompile") return r;
    }
    return nullptr;
  };
  auto c = Healthy();
  auto in = FirstTick(kT0);
  in.status["recompile"] = {{"state", "recompiled"},
                            {"to", "20261224T150000Z"},
                            {"message", "compiled again by fwl 0.19.0"}};
  c.Ingest(std::move(in));
  auto r = row(c.System("karl", "admin")["fd"]);
  ASSERT_TRUE(r.is_object());
  EXPECT_EQ(r["word"], "done");
  EXPECT_EQ(r["state"], "good");
  EXPECT_EQ(r["v"], "20261224T150000Z");
  EXPECT_EQ(LiveText(c, "policy"), "policy rules.fw f6bab8f in sync");

  // It could not: the policy's cell says so, and the row is bad.
  auto d = Healthy();
  auto bad = FirstTick(kT0);
  bad.status["recompile"] = {{"state", "failed"},
                             {"message", "error: 3:1: unexpected"}};
  d.Ingest(std::move(bad));
  EXPECT_EQ(LiveText(d, "policy"),
            "policy: not compiled by the installed fwl");
  EXPECT_EQ(d.Live()["state"]["policy"], "bad");
  r = row(d.System("karl", "admin")["fd"]);
  ASSERT_TRUE(r.is_object());
  EXPECT_EQ(r["state"], "bad");
  EXPECT_EQ(r["more"], "error: 3:1: unexpected");

  // Nothing to say: no row.
  auto e = Healthy();
  auto fine = FirstTick(kT0);
  fine.status["recompile"] = {{"state", "current"}};
  e.Ingest(std::move(fine));
  EXPECT_TRUE(row(e.System("karl", "admin")["fd"]).is_null());
}

TEST(System, ABundleStampIsAMoment) {
  EXPECT_EQ(StampSeconds("20261207T082737Z"), 1796632057);
  EXPECT_EQ(StampSeconds("19700101T000000Z"), 0);
  EXPECT_EQ(StampSeconds("2026-12-07"), 0);
  EXPECT_EQ(StampSeconds("20261207X082737Z"), 0);
  EXPECT_EQ(StampSeconds("2026120aT082737Z"), 0);
}

TEST(Change, WhatTheBoxMeasuredBeforeAndSince) {
  auto c = Healthy();
  WithDrops(&c, kT0);
  const auto base = c.Baseline();
  EXPECT_EQ(base["conns"], 5);
  EXPECT_EQ(base["armed"], 3);
  EXPECT_EQ(base["counters"]["lan/lan_dropped"], 2);
  EXPECT_EQ(c.CounterValues()["wan/wan_total"], (kT0 + 1) * 50);
  EXPECT_EQ(c.TableNames(), std::vector<std::string>{"banned"});
  const auto impact = c.Impact(base, kT0);
  auto row = [&impact](const std::string& k) {
    for (const auto& r : impact) {
      if (r["k"] == k) return r;
    }
    return json::object();
  };
  EXPECT_EQ(row("ports armed")["v"], "3 of 3");
  EXPECT_EQ(row("ports armed")["state"], "good");
  EXPECT_EQ(row("connections tracked")["v"],
            "5 now, 5 when it was applied");
  EXPECT_EQ(row("drops recorded since")["v"], "3");
  EXPECT_NE(row("count lan/lan_dropped")["v"].get<std::string>().find(
                "2 since the reload"),
            std::string::npos);
  // fd gone after the apply is the first thing the page must say.
  c.Ingest(DownTick(kT0 + 5));
  const auto down = c.Impact(base, kT0);
  ASSERT_EQ(down.size(), 1U);
  EXPECT_EQ(down[0]["state"], "bad");
  EXPECT_NE(down[0]["v"].get<std::string>().find("not answering"),
            std::string::npos);
}

TEST(Change, AnActionOnADropStartsFromWhatTheDropWas) {
  auto c = Healthy();
  auto in = FirstTick(kT0);
  in.source = PolicySource{};
  c.Ingest(std::move(in));
  auto t = Tick(kT0 + 1);
  t.drops = Ok(Drops(
      json::array({Event(1, kT0 + 1, "203.0.113.9", 443,
                         "drop if pkt.src_ip in banned", 5, "wan")}),
      1, 1));
  c.Ingest(std::move(t));
  const auto x = c.DropInspect(1);
  EXPECT_EQ(x["zone"], "wan");
  EXPECT_EQ(x["src"], "203.0.113.9");
  EXPECT_EQ(x["proto"], "tcp");
  EXPECT_EQ(x["dport"], 443);
  EXPECT_EQ(x["line"], 5);
  // The rule reads a learned table: its entry can be forgotten.
  EXPECT_EQ(x["forget_table"], "banned");
}

TEST(History, APolicysCountersDoNotSpendTheDashboardsMemory) {
  auto c = Healthy();
  auto in = FirstTick(kT0);
  json counters = json::array();
  for (int i = 0; i < 2000; ++i) {
    counters.push_back({{"name", "c" + std::to_string(i)},
                        {"packets", i},
                        {"read", true}});
  }
  in.counters = Ok(json{{"zones",
                         json::array({{{"zone", "wan"},
                                       {"counters", counters}}})}});
  c.Ingest(std::move(in));
  const auto series = c.System("", "")["ui"][3];
  EXPECT_EQ(series["k"], "Series");
  EXPECT_EQ(series["v"], "256");
}

// A rule's file and line, as a line of the assembled text: main.fw is
// cut where it imports, so its later lines are in a later run.
TEST(PolicySourceLines, AFilesLineIsALineOfTheText) {
  const auto a = ::f::policy::Assemble(
      {{"main.fw", "zone wan = [eth0]\nimport \"a/wan.fw\"\n# end\n"},
       {"a/wan.fw", "@xdp(wan)\ndefault drop\n"}});
  ASSERT_TRUE(a) << a.error();
  PolicySource src;
  src.segments = a->segments;
  EXPECT_EQ(src.DocLine("a/wan.fw", 2), 3);
  EXPECT_EQ(src.DocLine("main.fw", 3), 4);
  EXPECT_EQ(src.DocLine("main.fw", 2), 0);
  EXPECT_EQ(src.DocLine("", 7), 7);
}

}  // namespace
}  // namespace einheit::adapters::fw
