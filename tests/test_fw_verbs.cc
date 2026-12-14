/// @file test_fw_verbs.cc
/// @brief The words of `set table`, `set rule` and `ban`, read into
/// the console's forms, and every refusal they can end in.

#include <gtest/gtest.h>

#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/verbs.h"

namespace {

using json = nlohmann::json;
namespace fw = einheit::adapters::fw;
using Words = std::vector<std::string>;

auto Has(const std::string& text, const std::string& what) -> bool {
  return text.find(what) != std::string::npos;
}

// -- set rule ----------------------------------------------------------

TEST(RuleWords, RejectIsAnActionLikeDrop) {
  const auto r = fw::ParseRuleWords({"reject", "tcp", "23", "from",
                                     "203.0.113.0/24"});
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_TRUE(r->plain);
  EXPECT_EQ(r->rule.action, "reject");
  EXPECT_EQ(r->rule.proto, "tcp");
  EXPECT_EQ(r->rule.ports, std::vector<int>{23});
  EXPECT_NE(fw::RuleUsage().find("allow|drop|reject|count"),
            std::string::npos);
}

TEST(RuleWords, TheFirstVocabularyIsStillPlain) {
  const auto r = fw::ParseRuleWords({"allow", "tcp", "443", "from",
                                     "10.0.0.0/8", "to", "10.1.0.1"});
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_TRUE(r->plain);
  EXPECT_EQ(r->rule.action, "allow");
  EXPECT_EQ(r->rule.proto, "tcp");
  EXPECT_EQ(r->rule.ports, std::vector<int>{443});
  EXPECT_EQ(r->rule.src, "10.0.0.0/8");
  EXPECT_EQ(r->rule.dst, "10.1.0.1");
  EXPECT_EQ(r->at, 0);
}

TEST(RuleWords, TheBuildersVocabularyIsRead) {
  const auto r = fw::ParseRuleWords(
      {"drop", "tcp", "80,443", "8080", "from", "table", "blocked", "to",
       "table", "servers", "limit", "100", "at", "2"});
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_FALSE(r->plain);
  EXPECT_EQ(r->rule.ports, (std::vector<int>{80, 443, 8080}));
  EXPECT_EQ(r->rule.src_table, "blocked");
  EXPECT_EQ(r->rule.dst_table, "servers");
  EXPECT_EQ(r->rule.limit, 100);
  EXPECT_EQ(r->at, 2);
  // And it is a statement the console's form writes.
  EXPECT_EQ(fw::RenderRule(r->rule).value_or(""),
            fw::RenderRule(*fw::ParseRule(*fw::RenderRule(r->rule)))
                .value_or("?"));
}

TEST(RuleWords, ACounterHasANameAndAPlace) {
  const auto r = fw::ParseRuleWords({"count", "wan_ssh", "tcp", "22"});
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(r->rule.action, "count");
  EXPECT_EQ(r->rule.counter, "wan_ssh");
  EXPECT_FALSE(r->plain);
  const auto rep = fw::ParseRuleWords({"allow", "icmp", "replace", "3"});
  ASSERT_TRUE(rep.has_value()) << rep.error();
  EXPECT_EQ(rep->replace, 3);
}

TEST(RuleWords, EveryRefusalSaysWhatWasWrong) {
  const std::vector<std::pair<Words, std::string>> cases = {
      {{}, "no action"},
      {{"refuse"}, "allow, drop, reject, count <name> or proxy to"},
      {{"count"}, "counter's name"},
      {{"allow", "tcp", "80-90"}, "port range"},
      {{"allow", "tcp", "0"}, "not a port"},
      {{"allow", "tcp", "70000"}, "not a port"},
      {{"allow", "from"}, "`from` needs"},
      {{"allow", "from", "table"}, "table's name"},
      {{"allow", "limit", "fast"}, "`limit` needs a rate"},
      {{"allow", "at", "0"}, "needs a position"},
      {{"allow", "at", "1", "replace", "2"}, "one place"},
      {{"allow", "sideways"}, "not part of a rule"},
      {{"allow", "443"}, ""},
      {{"allow", "from", "banana"}, "not an IPv4 address"},
  };
  for (const auto& [words, want] : cases) {
    const auto r = fw::ParseRuleWords(words);
    ASSERT_FALSE(r.has_value()) << (words.empty() ? "" : words.back());
    EXPECT_TRUE(Has(r.error(), want)) << r.error();
  }
  EXPECT_TRUE(Has(fw::RuleUsage(), "from table <t>"));
}

// -- set table ---------------------------------------------------------

TEST(TableWords, ANewTableIsWhatTheWordsSay) {
  const auto d = fw::ParseTableWords(
      "blocked",
      {"kind", "cidr4", "max", "4096", "source",
       "/etc/f/tables/blocked.txt", "writable", "on"},
      std::nullopt);
  ASSERT_TRUE(d.has_value()) << d.error();
  EXPECT_EQ(d->name, "blocked");
  EXPECT_EQ(d->kind, "cidr4");
  EXPECT_EQ(d->max, "4096");
  EXPECT_TRUE(d->writable);
  EXPECT_EQ(fw::TableRefusal(*d, {}), "");
}

TEST(TableWords, AChangeKeepsWhatItDoesNotName) {
  fw::TableDecl have;
  have.name = "blocked";
  have.kind = "cidr4";
  have.max = "4096";
  have.source = "/etc/f/tables/blocked.txt";
  const auto bigger = fw::ParseTableWords("blocked", {"max", "65536"}, have);
  ASSERT_TRUE(bigger.has_value()) << bigger.error();
  EXPECT_EQ(bigger->max, "65536");
  EXPECT_EQ(bigger->kind, "cidr4");
  EXPECT_EQ(bigger->source, "/etc/f/tables/blocked.txt");
  // From a file to learned: one goes, the other comes.
  const auto learned = fw::ParseTableWords(
      "blocked", {"source", "none", "ttl", "600"}, have);
  ASSERT_TRUE(learned.has_value()) << learned.error();
  EXPECT_TRUE(learned->source.empty());
  EXPECT_EQ(learned->ttl, "600");
  EXPECT_FALSE(learned->writable);
}

TEST(TableWords, WhatIsNotATablesIsRefused) {
  EXPECT_TRUE(Has(fw::ParseTableWords("t", {}, std::nullopt).error(),
                  "needs at least its kind"));
  EXPECT_TRUE(Has(fw::ParseTableWords("t", {"kind"}, std::nullopt).error(),
                  "`kind` needs a value"));
  EXPECT_TRUE(Has(fw::ParseTableWords("t", {"colour", "red"}, std::nullopt)
                      .error(),
                  "not something a table has"));
  EXPECT_TRUE(Has(fw::ParseTableWords("t", {"writable", "yes"},
                                      std::nullopt)
                      .error(),
                  "on or off"));
}

// -- ban ---------------------------------------------------------------

auto Tables(std::initializer_list<json> rows) -> json {
  return {{"tables", json(rows)}};
}

const json kBlocked = {{"name", "blocked"}, {"kind", "cidr4"},
                       {"writable", true}, {"lifetime", "fed"}};
const json kBanned = {{"name", "banned"}, {"kind", "ipv4"},
                      {"writable", false}, {"lifetime", "learned"}};
const json kFeed = {{"name", "feed"}, {"kind", "cidr4"},
                    {"writable", false}, {"lifetime", "fed"}};

TEST(Ban, TheOneWritableTableNeedsNoName) {
  const auto t = fw::PickBanTable(Tables({kBlocked, kBanned, kFeed}), "",
                                  false);
  ASSERT_TRUE(t.has_value()) << t.error().message;
  EXPECT_EQ(t->table, "blocked");
  EXPECT_FALSE(t->learned);
}

TEST(Ban, AFreshBoxIsToldHowToMakeATable) {
  for (const auto& tables : {Tables({}), Tables({kBanned, kFeed})}) {
    const auto t = fw::PickBanTable(tables, "", false);
    ASSERT_FALSE(t.has_value());
    EXPECT_TRUE(Has(t.error().message, "no writable table of addresses"));
    EXPECT_TRUE(Has(t.error().message, "Nothing was banned"));
    // The whole way there, as commands.
    for (const char* step :
         {"configure", "set table blocked kind cidr4 max 4096 source "
                       "/etc/f/tables/blocked.txt writable on",
          "set rule <zone> drop from table blocked at 1",
          "commit confirmed", "confirm", "`ban <address>` again"}) {
      EXPECT_TRUE(Has(t.error().hint, step)) << step;
    }
  }
}

TEST(Ban, SeveralTablesHaveToBeToldApart) {
  json second = kBlocked;
  second["name"] = "partners";
  const auto t = fw::PickBanTable(Tables({kBlocked, second}), "", false);
  ASSERT_FALSE(t.has_value());
  EXPECT_TRUE(Has(t.error().message, "blocked, partners"));
  EXPECT_EQ(t.error().hint, "ban <address> blocked");
}

TEST(Ban, ANamedTableIsHeldToWhatItIs) {
  const auto tables = Tables({kBlocked, kBanned, kFeed});
  EXPECT_EQ(fw::PickBanTable(tables, "blocked", false)->table, "blocked");
  const auto learned = fw::PickBanTable(tables, "banned", false);
  ASSERT_FALSE(learned.has_value());
  EXPECT_TRUE(Has(learned.error().message, "written by the policy's own "
                                           "rules"));
  const auto fed = fw::PickBanTable(tables, "feed", false);
  ASSERT_FALSE(fed.has_value());
  EXPECT_TRUE(Has(fed.error().hint, "set table feed writable on"));
  const auto none = fw::PickBanTable(tables, "nope", false);
  ASSERT_FALSE(none.has_value());
  EXPECT_TRUE(Has(none.error().message, "no table nope"));
}

TEST(Ban, AnUnbanReachesWhatARuleBanned) {
  const auto named = fw::PickBanTable(Tables({kBlocked, kBanned}), "banned",
                                      true);
  ASSERT_TRUE(named.has_value());
  EXPECT_TRUE(named->learned);
  // Two tables a ban could be in: say which.
  const auto both = fw::PickBanTable(Tables({kBlocked, kBanned}), "", true);
  ASSERT_FALSE(both.has_value());
  EXPECT_TRUE(Has(both.error().hint, "unban <address>"));
  const auto only = fw::PickBanTable(Tables({kBanned}), "", true);
  ASSERT_TRUE(only.has_value());
  EXPECT_EQ(only->table, "banned");
  EXPECT_FALSE(fw::PickBanTable(Tables({kFeed}), "", true).has_value());
}

// -- show drops filters, show zones rate -------------------------------

auto Drop(const std::string& zone, const std::string& src,
          std::int64_t time_s) -> json {
  return {{"zone", zone}, {"src", src},
          {"time_ns", time_s * 1'000'000'000}};
}

TEST(DropFilter, TheWordsAreRead) {
  const auto f = fw::ParseDropFilter(
      {"zone", "wan", "source", "203.0.113.0/24", "since", "10m"});
  ASSERT_TRUE(f.has_value()) << f.error();
  EXPECT_EQ(f->zone, "wan");
  EXPECT_EQ(f->source, "203.0.113.0/24");
  EXPECT_EQ(f->since_s, 600);
  EXPECT_FALSE(f->follow);
  EXPECT_TRUE(fw::ParseDropFilter({})->Empty());
  EXPECT_TRUE(fw::ParseDropFilter({"--follow"})->follow);
  EXPECT_EQ(fw::ParseDropFilter({"since", "2h"})->since_s, 7200);
  EXPECT_EQ(fw::ParseDropFilter({"since", "45"})->since_s, 45);
}

TEST(DropFilter, WhatIsNotAFilterSaysWhatOneIs) {
  EXPECT_TRUE(Has(fw::ParseDropFilter({"port", "22"}).error(),
                  "`zone <name>`"));
  EXPECT_TRUE(Has(fw::ParseDropFilter({"zone"}).error(), "needs a value"));
  EXPECT_TRUE(Has(fw::ParseDropFilter({"source", "banana"}).error(),
                  "not an address"));
  EXPECT_TRUE(Has(fw::ParseDropFilter({"source", "10.0.0.0/40"}).error(),
                  "not an address"));
  EXPECT_TRUE(Has(fw::ParseDropFilter({"since", "soon"}).error(),
                  "30s, 10m or 2h"));
}

TEST(DropFilter, EventsAreKeptByZoneSourceAndAge) {
  const json reply = {
      {"enabled", true},
      {"events",
       {Drop("wan", "203.0.113.7", 1000), Drop("wan", "198.51.100.1", 1500),
        Drop("lan", "203.0.113.9", 1990), Drop("wan", "2001:db8::7", 1995),
        Drop("wan", "203.0.113.200", 1999)}}};
  const std::int64_t now = 2000LL * 1'000'000'000;
  auto zone = fw::FilterDrops(reply, *fw::ParseDropFilter({"zone", "lan"}),
                              now);
  EXPECT_EQ(zone["events"].size(), 1u);
  EXPECT_EQ(zone["filter"]["held"], 5);
  EXPECT_EQ(zone["filter"]["text"], "zone lan");
  auto net = fw::FilterDrops(
      reply, *fw::ParseDropFilter({"source", "203.0.113.0/24"}), now);
  EXPECT_EQ(net["events"].size(), 3u);
  auto one = fw::FilterDrops(
      reply, *fw::ParseDropFilter({"source", "203.0.113.7"}), now);
  EXPECT_EQ(one["events"].size(), 1u);
  auto v6 = fw::FilterDrops(
      reply, *fw::ParseDropFilter({"source", "2001:db8::/32"}), now);
  ASSERT_EQ(v6["events"].size(), 1u);
  EXPECT_EQ(v6["events"][0]["src"], "2001:db8::7");
  auto recent = fw::FilterDrops(
      reply,
      *fw::ParseDropFilter({"zone", "wan", "source", "203.0.113.0/24",
                            "since", "1m"}),
      now);
  ASSERT_EQ(recent["events"].size(), 1u);
  EXPECT_EQ(recent["events"][0]["src"], "203.0.113.200");
  EXPECT_EQ(recent["filter"]["text"],
            "zone wan, source 203.0.113.0/24, the last 1 min");
  // No filter, no change.
  EXPECT_EQ(fw::FilterDrops(reply, {}, now), reply);
}

auto Zone(const std::string& name, std::uint64_t allowed,
          std::uint64_t dropped, bool on = true) -> json {
  return {{"zone", name},
          {"stats",
           {{"enabled", on},
            {"allowed", {{"packets", allowed}, {"bytes", allowed * 100}}},
            {"dropped", {{"packets", dropped}, {"bytes", dropped * 60}}}}}};
}

TEST(ZoneRates, ARateIsTheDifferenceOverTheTime) {
  const json first = json::array({Zone("wan", 1000, 10), Zone("lan", 5, 5),
                                  Zone("dmz", 0, 0, false)});
  const json second = json::array({Zone("wan", 1200, 30), Zone("lan", 5, 5),
                                   Zone("dmz", 0, 0, false)});
  const auto out = fw::ZoneRates(first, second, 2.0);
  EXPECT_DOUBLE_EQ(out[0]["stats"]["rate"]["allowed_pps"].get<double>(),
                   100.0);
  EXPECT_DOUBLE_EQ(out[0]["stats"]["rate"]["dropped_pps"].get<double>(),
                   10.0);
  EXPECT_DOUBLE_EQ(out[0]["stats"]["rate"]["allowed_bps"].get<double>(),
                   100.0 * 100 * 8);
  EXPECT_DOUBLE_EQ(out[1]["stats"]["rate"]["allowed_pps"].get<double>(),
                   0.0);
  // A zone that does not count has no rate, not a zero.
  EXPECT_FALSE(out[2]["stats"].contains("rate"));
}

TEST(ZoneRates, CountersThatWentBackwardsGiveNoRate) {
  // A reload between the samples starts the counters again.
  const auto out = fw::ZoneRates(json::array({Zone("wan", 1000, 10)}),
                                 json::array({Zone("wan", 3, 0)}), 2.0);
  EXPECT_FALSE(out[0]["stats"].contains("rate"));
  // And a zone that was not there before has none either.
  const auto fresh = fw::ZoneRates(json::array(),
                                   json::array({Zone("new", 3, 0)}), 2.0);
  EXPECT_FALSE(fresh[0]["stats"].contains("rate"));
}

}  // namespace
