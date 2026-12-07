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
      {{"reject"}, "allow, drop or count"},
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

}  // namespace
